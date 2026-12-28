package identityaccess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

type passwordEntropyProbe struct {
	testing    *testing.T
	repository *coreRepository
}

func coreTOTPKeyring() iamv1.TOTPKeyring {
	material, _ := iamv1.NewSecret(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x76}, 32)))
	return iamv1.TOTPKeyring{APIVersion: iamv1.APIVersion, Kind: "TOTPKeyring", Purpose: iamv1.TOTPWrappingPurpose,
		Scope:          iamv1.TOTPWrappingScope{InstallationID: "installation-example", BootstrapDigest: "sha256:" + strings.Repeat("a", 64)},
		KeysetRevision: 1, ActiveKeyID: "totp-test", Keys: []iamv1.TOTPWrappingKey{{KeyID: "totp-test", FormatVersion: 1, KeyMaterial: material}}}
}

func newCoreAuthority(repository Repository, config Config) (*Authority, error) {
	keyring := coreTOTPKeyring()
	config.TOTPKeyring = &keyring
	return NewAuthority(repository, config)
}

func TestCurrentIdentityEntryCapabilitiesUseExactAuthority(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	// Exercise the pure projection with a valid authority snapshot. This does
	// not substitute for the HTTP/real-database authentication gates.
	subject := SessionCredential{Subject: authority.SubjectContext{
		Organization: tx.organization, Principal: tx.principal, InstallationID: tx.status.InstallationID,
		Session: iamv1.Session{APIVersion: iamv1.APIVersion, Kind: "Session", ID: "capability-session",
			AccountID: tx.organization.ID, PrincipalID: tx.principal.ID, Status: iamv1.SessionActive,
			IssuedAt: tx.now.Add(-time.Minute), ExpiresAt: tx.now.Add(time.Hour)},
		Boundary: &authority.ResolvedUserBoundary{State: "NONE", AccountID: tx.organization.ID,
			UserID: tx.principal.ID, UserResourceVersion: tx.principal.ResourceVersion},
	}}
	subject.Subject.Principal.MustChangePassword = false
	account := iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: string(tx.organization.ID)}
	user := iamv1.ResourceReference{Kind: iamv1.ResourceUser, ID: string(tx.principal.ID)}
	expected := map[iamv1.Action]iamv1.ResourceReference{
		iamv1.ActionIAMAccessKeyList:      user,
		iamv1.ActionIAMAccessAnalyzerList: account, iamv1.ActionIAMAccessAnalyzerCreate: account,
		iamv1.ActionIAMSecurityReportCreate: account, iamv1.ActionIAMServiceRoleTemplateList: account,
		iamv1.ActionIAMServiceLinkedRoleList: account, iamv1.ActionIAMSecuritySettingsRead: account,
		iamv1.ActionIAMSecuritySettingsUpdate: account,
	}
	project := func(value SessionCredential, root bool) map[iamv1.Action]iamv1.ActionCapability {
		t.Helper()
		capabilities, err := currentIdentityCapabilities(value, root, tx.now)
		if err != nil {
			t.Fatal("project current authority", err)
		}
		result := map[iamv1.Action]iamv1.ActionCapability{}
		for _, capability := range capabilities {
			if _, duplicate := result[capability.Action]; duplicate {
				t.Fatal("duplicate entry capability", capability.Action)
			}
			result[capability.Action] = capability
		}
		for action, resource := range expected {
			if result[action].Resource != resource {
				t.Fatalf("missing or wrongly scoped entry %s: %+v", action, result[action])
			}
		}
		return result
	}
	for _, capability := range project(subject, false) {
		if capability.Available || capability.RestrictionReason != iamv1.CapabilityAuthorityRequired {
			t.Fatal("ungranted subject acquired an entry", capability)
		}
	}
	policy := func(id string, action iamv1.Action, resource iamv1.ResourceReference, effect iamv1.PolicyEffect) authority.AttachedPolicy {
		t.Helper()
		document := iamv1.PolicyDocument{LanguageVersion: "1", Scope: iamv1.AuthorityScopeTenant,
			Statements: []iamv1.PolicyStatement{{SID: "exact", Effect: effect, Actions: []iamv1.Action{action},
				Resources: []iamv1.PolicyResourceSelector{{Kind: resource.Kind, Match: iamv1.PolicyResourceExact, ID: resource.ID}}}}}
		profiles := iamv1.AllAuthorizationProfiles()
		compilation, err := iamv1.CompilePolicyDocument(document, profiles)
		if err != nil {
			t.Fatal(err)
		}
		_, digest, err := iamv1.CanonicalizePolicyCompilation(document, compilation, profiles)
		if err != nil {
			t.Fatal(err)
		}
		version := iamv1.PolicyVersion{ID: iamv1.PolicyVersionID(id + "-v1"),
			PolicyID: iamv1.PolicyID(id), ContractVersion: iamv1.PolicyVersionCompiledContract,
			Document: document, Compilation: &compilation, ContentDigest: digest}
		return authority.AttachedPolicy{Version: version, Profiles: profiles,
			Policy: iamv1.Policy{APIVersion: iamv1.APIVersion, Kind: "Policy", ID: version.PolicyID, AccountID: tx.organization.ID,
				Management: iamv1.PolicyCustomerManaged, DisplayName: id, Scope: iamv1.AuthorityScopeTenant,
				Status: iamv1.PolicyActive, DefaultVersionID: version.ID, ResourceVersion: 1, CreatedAt: tx.now, UpdatedAt: tx.now},
			Attachment: iamv1.PolicyAttachment{APIVersion: iamv1.APIVersion, Kind: "PolicyAttachment", ID: iamv1.PolicyAttachmentID(id + "-attachment"),
				AccountID: tx.organization.ID, Target: iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: user.ID},
				PolicyID: version.PolicyID, Scope: iamv1.AuthorityScopeTenant, ResourceVersion: 1, CreatedAt: tx.now, UpdatedAt: tx.now}}
	}
	for action, resource := range expected {
		t.Run(string(action), func(t *testing.T) {
			value := subject
			grant := policy("entry-policy", action, resource, iamv1.PolicyAllow)
			value.Subject.Policies = []authority.AttachedPolicy{grant}
			for projectedAction, capability := range project(value, false) {
				if capability.Available != (projectedAction == action) {
					t.Fatalf("exact grant widened or lost: %s %+v", action, capability)
				}
			}
			value.Subject.Policies = append(value.Subject.Policies, policy("entry-deny", action, resource, iamv1.PolicyDeny))
			if project(value, false)[action].Available {
				t.Fatal("explicit deny ignored")
			}
			value.Subject.Policies = []authority.AttachedPolicy{grant}
			value.Subject.Principal.MustChangePassword = true
			if result := project(value, false)[action]; result.Available || result.RestrictionReason != iamv1.CapabilityCurrentCredentialChangeRequired {
				t.Fatal("forced password session acquired entry", result)
			}
			value.Subject.Principal.MustChangePassword = false
			foreign := resource
			foreign.ID = "other-target"
			value.Subject.Policies = []authority.AttachedPolicy{policy("other-target", action, foreign, iamv1.PolicyAllow)}
			if project(value, false)[action].Available {
				t.Fatal("grant for another exact target widened")
			}
			boundary := policy("entry-boundary", iamv1.ActionIAMUserList, account, iamv1.PolicyAllow)
			value.Subject.Policies = []authority.AttachedPolicy{grant}
			value.Subject.Boundary = &authority.ResolvedUserBoundary{State: "BOUND", AccountID: tx.organization.ID,
				UserID: tx.principal.ID, UserResourceVersion: tx.principal.ResourceVersion, BoundaryID: "entry-boundary", ResourceVersion: 1,
				Policy: &boundary.Policy, Version: &boundary.Version, Profiles: boundary.Profiles}
			if project(value, false)[action].Available {
				t.Fatal("entry ignored current boundary")
			}
		})
	}
	t.Run("policy publication needs authority and current delegation prerequisites", func(t *testing.T) {
		value := subject
		grant := policy("policy-create-entry", iamv1.ActionIAMPolicyCreate, account, iamv1.PolicyAllow)
		value.Subject.Policies = []authority.AttachedPolicy{grant}
		if capability := project(value, true)[iamv1.ActionIAMPolicyCreate]; !capability.Available || capability.Resource != account {
			t.Fatal("Root lost exact Policy publication grant", capability)
		}
		if project(value, false)[iamv1.ActionIAMPolicyCreate].Available {
			t.Fatal("unbounded delegate acquired Policy publication")
		}
		boundary := policy("policy-publication-boundary", iamv1.ActionIAMPolicyCreate, account, iamv1.PolicyAllow)
		value.Subject.Boundary = &authority.ResolvedUserBoundary{State: "BOUND", AccountID: tx.organization.ID,
			UserID: tx.principal.ID, UserResourceVersion: tx.principal.ResourceVersion, BoundaryID: "publication-boundary", ResourceVersion: 1,
			Policy: &boundary.Policy, Version: &boundary.Version, Profiles: boundary.Profiles}
		if !project(value, false)[iamv1.ActionIAMPolicyCreate].Available {
			t.Fatal("bounded delegate lost explicit Policy publication grant")
		}
		value.Subject.Policies = append(value.Subject.Policies, policy("policy-create-deny", iamv1.ActionIAMPolicyCreate, account, iamv1.PolicyDeny))
		if project(value, false)[iamv1.ActionIAMPolicyCreate].Available {
			t.Fatal("publication ignored explicit Deny")
		}
		value.Subject.Policies = nil
		if project(value, false)[iamv1.ActionIAMPolicyCreate].Available || project(value, true)[iamv1.ActionIAMPolicyCreate].Available {
			t.Fatal("boundary or Root label became a positive grant")
		}
		// Platform binding is a separate protected-identity prerequisite, not
		// a tenant permission. Check the predicate without inventing a policy.
		value.Subject.Policies = []authority.AttachedPolicy{{Attachment: iamv1.PolicyAttachment{Scope: iamv1.AuthorityScopeInstallation}}}
		if hasPolicyPublicationPrerequisites(value, false) {
			t.Fatal("platform-bound delegate acquired tenant publication")
		}
	})
	subject.Subject.Policies = []authority.AttachedPolicy{policy("own-key-list", iamv1.ActionIAMAccessKeyList, user, iamv1.PolicyAllow)}
	if result := project(subject, true)[iamv1.ActionIAMAccessKeyList]; result.Available || result.RestrictionReason != iamv1.CapabilityRootIdentityProtected {
		t.Fatal("root acquired a forbidden key directory", result)
	}
	subject.Subject.Policies = nil // A later current snapshot after revocation.
	if project(subject, false)[iamv1.ActionIAMAccessKeyList].Available {
		t.Fatal("entry reused prior permission")
	}
	if len(tx.authorizations) != 0 {
		t.Fatal("UI projection persisted an authorization decision")
	}
}

func TestLoginChallengeIssuerRequiresExactLockedCeremony(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{NewID: func(string) (string, error) { return "challenge-issued", nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range []struct {
		state         LoginAuthenticationState
		forced        bool
		purpose, step string
	}{
		{LoginAuthenticationState{State: "BOUND", Revision: 2, FactorID: "factor-one"}, false, "LOGIN", "TOTP"},
		{LoginAuthenticationState{State: "RECOVERY_REQUIRED", Revision: 3}, false, "LOGIN", "RECOVER"},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, EnrollmentRequired: true}, false, "ENROLLMENT", "ENROLLMENT"},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, EnrollmentRequired: true}, true, "ENROLLMENT", "PASSWORD_CHANGE"},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1}, false, "", ""},
		{LoginAuthenticationState{State: "BOUND", Revision: 2, FactorID: "factor-one", EnrollmentRequired: true}, false, "", ""},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, PasswordResetReason: iamv1.PasswordResetExpired}, false, "LOGIN", "PASSWORD_CHANGE"},
		{LoginAuthenticationState{State: "REMOVED", Revision: 3, PasswordResetReason: iamv1.PasswordResetAgeUnknown}, false, "LOGIN", "PASSWORD_CHANGE"},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, EnrollmentRequired: true, PasswordResetReason: iamv1.PasswordResetExpired}, false, "ENROLLMENT", "PASSWORD_CHANGE"},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, PasswordExpiryMode: iamv1.PasswordExpiryAdminReset, PasswordResetReason: iamv1.PasswordResetExpired}, true, "", ""},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, EnrollmentRequired: true, PasswordExpiryMode: iamv1.PasswordExpiryAdminReset, PasswordResetReason: iamv1.PasswordResetAgeUnknown}, true, "", ""},
		{LoginAuthenticationState{State: "BOUND", Revision: 2, FactorID: "factor-one", PasswordExpiryMode: iamv1.PasswordExpiryAdminReset, PasswordResetReason: iamv1.PasswordResetExpired}, false, "LOGIN", "TOTP"},
		{LoginAuthenticationState{State: "RECOVERY_REQUIRED", Revision: 3, PasswordResetReason: iamv1.PasswordResetExpired}, false, "LOGIN", "RECOVER"},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, PasswordResetReason: "UNKNOWN"}, false, "", ""},
		{LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, PasswordExpiryMode: "UNKNOWN", PasswordResetReason: iamv1.PasswordResetExpired}, false, "", ""},
	} {
		if original.state.PasswordExpiryMode == "" {
			original.state.PasswordExpiryMode = iamv1.PasswordExpiryChange
		}
		for _, sample := range []struct{ purpose, step string }{
			{"LOGIN", "TOTP"}, {"LOGIN", "RECOVER"}, {"LOGIN", "PASSWORD_CHANGE"},
			{"ENROLLMENT", "ENROLLMENT"}, {"ENROLLMENT", "PASSWORD_CHANGE"}, {"RECOVERY", "ENROLLMENT"},
		} {
			tx.loginChallenge = iamv1.AuthenticationChallenge{APIVersion: iamv1.APIVersion, Kind: "AuthenticationChallenge", ID: "challenge-issued",
				Purpose: sample.purpose, NextStep: sample.step, ExpiresAt: tx.now.Add(5 * time.Minute)}
			result, err := service.createLoginChallenge(t.Context(), tx, PasswordAttempt{MustChangePassword: original.forced}, original.state,
				"request-one", "sha256:"+strings.Repeat("a", 64))
			if sample.purpose == original.purpose && sample.step == original.step {
				if err != nil || iamv1.ValidateLoginResponse(result) != nil || result.Credential.Present() || result.Session != (iamv1.Session{}) {
					t.Fatalf("exact ceremony was not issued as a restricted challenge: state=%+v: %v", original.state, err)
				}
			} else if !errors.Is(err, ErrUnavailable) || result.ChallengeCredential.Present() || result.Credential.Present() || result.Challenge != nil {
				t.Fatalf("issuer leaked another ceremony or secret: state=%+v: %v", original.state, err)
			}
		}
	}
}

func TestEnrollmentInspectionRequiresExactCeremonyAndPrivateSubject(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Bootstrap(t.Context(), coreBootstrap(t)); err != nil {
		t.Fatal(err)
	}
	issued, err := service.credentials.Issue(authority.CredentialAuthenticationChallenge, "first-enrollment")
	if err != nil {
		t.Fatal(err)
	}
	tx.challengeLookupDigest = issued.LookupDigest
	for _, step := range []string{"PASSWORD_CHANGE", "ENROLLMENT"} {
		t.Run(step, func(t *testing.T) {
			tx.challengeCredential = AuthenticationChallengeCredential{AccountID: tx.organization.ID, UserID: tx.principal.ID,
				ID: "first-enrollment", Purpose: "ENROLLMENT", NextStep: step, VerificationDigest: issued.VerificationDigest}
			original := EnrollmentChallengeInspection{CredentialGeneration: 1, FactorRevision: 1, State: iamv1.EnrollmentChallengeState{
				Challenge: iamv1.AuthenticationChallenge{APIVersion: iamv1.APIVersion, Kind: "AuthenticationChallenge", ID: "first-enrollment",
					Purpose: "ENROLLMENT", NextStep: step, ExpiresAt: tx.now.Add(5 * time.Minute)}}}
			contact := iamv1.NotificationContact{APIVersion: iamv1.APIVersion, Kind: "NotificationContact", AccountID: tx.organization.ID,
				UserID: tx.principal.ID, State: "NONE", ResourceVersion: 0}
			if step == "ENROLLMENT" {
				original.State.NotificationContact = &contact
			}
			tx.enrollmentInspection = original
			request := iamv1.InspectEnrollmentChallengeRequest{ChallengeCredential: issued.Credential}
			response, err := service.InspectEnrollmentChallenge(t.Context(), "first-enrollment", request)
			if err != nil || iamv1.ValidateEnrollmentChallengeState(response) != nil || response.Challenge.NextStep != step {
				t.Fatal("exact original enrollment ceremony could not be observed", err)
			}
			for name, mutate := range map[string]func(*EnrollmentChallengeInspection){
				"missing_generation": func(v *EnrollmentChallengeInspection) { v.CredentialGeneration = 0 },
				"wrong_challenge":    func(v *EnrollmentChallengeInspection) { v.State.Challenge.ID = "another-challenge" },
				"wrong_purpose":      func(v *EnrollmentChallengeInspection) { v.State.Challenge.Purpose = "RECOVERY" },
				"wrong_step":         func(v *EnrollmentChallengeInspection) { v.State.Challenge.NextStep = "TOTP" },
				"foreign_contact": func(v *EnrollmentChallengeInspection) {
					foreign := contact
					foreign.AccountID = "foreign-account"
					v.State.NotificationContact = &foreign
				},
				"foreign_user": func(v *EnrollmentChallengeInspection) {
					foreign := contact
					foreign.UserID = "another-user"
					v.State.NotificationContact = &foreign
				},
				"wrong_stage_projection": func(v *EnrollmentChallengeInspection) {
					if step == "PASSWORD_CHANGE" {
						v.State.NotificationContact = &contact
					} else {
						v.State.NotificationContact = nil
					}
				},
			} {
				t.Run(name, func(t *testing.T) {
					tx.enrollmentInspection = original
					mutate(&tx.enrollmentInspection)
					result, err := service.InspectEnrollmentChallenge(t.Context(), "first-enrollment", request)
					if !errors.Is(err, ErrUnavailable) || result.Challenge.ID != "" || result.NotificationContact != nil || result.Enrollment != nil {
						t.Fatal("invalid authority projection escaped to the caller", err)
					}
				})
			}
		})
	}
	for _, purpose := range []string{"LOGIN", "RECOVERY"} {
		tx.challengeCredential.Purpose = purpose
		tx.enrollmentReads = 0
		_, err := service.InspectEnrollmentChallenge(t.Context(), "first-enrollment", iamv1.InspectEnrollmentChallengeRequest{ChallengeCredential: issued.Credential})
		if !errors.Is(err, ErrUnauthenticated) || tx.enrollmentReads != 0 {
			t.Fatal("another ceremony acquired initial enrollment observation", err)
		}
	}
	if len(tx.sessions) != 0 || len(tx.totpReservations) != 0 {
		t.Fatal("read-only enrollment inspection created authentication authority")
	}
}

func TestRequiredInitialEnrollmentNeverFallsBackToPasswordSession(t *testing.T) {
	for _, forced := range []bool{false, true} {
		t.Run(fmt.Sprintf("forced_%t", forced), func(t *testing.T) {
			tx := newCoreTransaction()
			service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{NewID: func(prefix string) (string, error) { return prefix + "-test", nil }})
			if err != nil {
				t.Fatal(err)
			}
			document := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), document); err != nil {
				t.Fatal(err)
			}
			user := tx.users[document.Administrator.ID]
			user.MustChangePassword = forced
			tx.users[user.ID] = user
			tx.loginAuthenticationState = &LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, EnrollmentRequired: true, PasswordExpiryMode: iamv1.PasswordExpiryChange}
			step := "ENROLLMENT"
			if forced {
				step = "PASSWORD_CHANGE"
			}
			tx.loginChallenge = iamv1.AuthenticationChallenge{APIVersion: iamv1.APIVersion, Kind: "AuthenticationChallenge", ID: "authentication-challenge-test",
				Purpose: "ENROLLMENT", NextStep: step, ExpiresAt: tx.now.Add(5 * time.Minute)}
			response, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: document.Administrator.LoginName, Password: document.Administrator.Password, RequestID: "initial-login"})
			if err != nil || iamv1.ValidateLoginResponse(response) != nil || response.Outcome != "CHALLENGE_REQUIRED" ||
				response.Challenge.NextStep != step || response.Credential.Present() || response.Session != (iamv1.Session{}) || len(tx.sessions) != 0 {
				t.Fatal("required first enrollment created or leaked a password Session", err)
			}
		})
	}
}

func TestPasswordOnlyExpiryCannotIssueOrdinarySession(t *testing.T) {
	for _, sample := range []struct {
		name, state, purpose string
		revision             uint64
		enrollment           bool
		mode                 iamv1.PasswordExpiryMode
		reason               iamv1.PasswordResetReason
	}{
		{"expired", "NEVER_BOUND", "LOGIN", 1, false, iamv1.PasswordExpiryChange, iamv1.PasswordResetExpired},
		{"unknown_age", "REMOVED", "LOGIN", 3, false, iamv1.PasswordExpiryChange, iamv1.PasswordResetAgeUnknown},
		{"required_enrollment", "NEVER_BOUND", "ENROLLMENT", 1, true, iamv1.PasswordExpiryChange, iamv1.PasswordResetExpired},
		{"missing_mode", "NEVER_BOUND", "", 1, false, "", ""},
		{"invalid_reason", "NEVER_BOUND", "", 1, false, iamv1.PasswordExpiryChange, "UNKNOWN"},
	} {
		t.Run(sample.name, func(t *testing.T) {
			tx := newCoreTransaction()
			service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{NewID: func(prefix string) (string, error) { return prefix + "-expiry", nil }})
			if err != nil {
				t.Fatal(err)
			}
			document := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), document); err != nil {
				t.Fatal(err)
			}
			tx.loginAuthenticationState = &LoginAuthenticationState{State: sample.state, Revision: sample.revision,
				EnrollmentRequired: sample.enrollment, PasswordExpiryMode: sample.mode, PasswordResetReason: sample.reason}
			tx.loginChallenge = iamv1.AuthenticationChallenge{APIVersion: iamv1.APIVersion, Kind: "AuthenticationChallenge",
				ID: "authentication-challenge-expiry", Purpose: sample.purpose, NextStep: "PASSWORD_CHANGE", ExpiresAt: tx.now.Add(5 * time.Minute)}
			response, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: document.Administrator.LoginName,
				Password: document.Administrator.Password, RequestID: "expiry-login"})
			if response.Credential.Present() || response.Session != (iamv1.Session{}) || len(tx.sessions) != 0 || len(tx.totpReservations) != 0 {
				t.Fatal("password-only expiry created ordinary or synthetic MFA authority")
			}
			if sample.purpose == "" {
				if !errors.Is(err, ErrUnavailable) || response.Challenge != nil || response.ChallengeCredential.Present() {
					t.Fatal("missing or unknown expiry authority became a password-only fallback", err)
				}
			} else if err != nil || response.Outcome != iamv1.LoginChallengeRequired || response.Challenge == nil ||
				response.Challenge.Purpose != sample.purpose || response.Challenge.NextStep != "PASSWORD_CHANGE" || !response.ChallengeCredential.Present() {
				t.Fatal("password expiry did not preserve its exact restricted next step", err)
			}
		})
	}
}

func TestPasswordResetTerminalRequiresCommittedProofAndContainsNoAuthority(t *testing.T) {
	for _, sample := range []struct {
		name                                  string
		reason                                iamv1.PasswordResetReason
		enrollment, wrongPassword, failCommit bool
	}{
		{"expired", iamv1.PasswordResetExpired, false, false, false},
		{"age_unknown_required_enrollment", iamv1.PasswordResetAgeUnknown, true, false, false},
		{"wrong_password", iamv1.PasswordResetExpired, false, true, false},
		{"unknown_commit", iamv1.PasswordResetExpired, false, false, true},
		{"invalid_result", "UNKNOWN", false, false, false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			tx := newCoreTransaction()
			repository := &coreRepository{transaction: tx}
			service, err := newCoreAuthority(repository, Config{})
			if err != nil {
				t.Fatal(err)
			}
			document := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), document); err != nil {
				t.Fatal(err)
			}
			tx.loginAuthenticationState = &LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1,
				EnrollmentRequired: sample.enrollment, PasswordExpiryMode: iamv1.PasswordExpiryAdminReset, PasswordResetReason: iamv1.PasswordResetExpired}
			tx.passwordResetReason = sample.reason
			if sample.failCommit {
				repository.afterTransaction = func(err error) error {
					if tx.passwordResetRequirement != nil {
						return ErrUnavailable
					}
					return err
				}
			}
			password := document.Administrator.Password
			if sample.wrongPassword {
				password, err = iamv1.NewSecret("Wrong-Password-For-Expiry-73!")
				if err != nil {
					t.Fatal(err)
				}
			}
			response, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: document.Administrator.LoginName, Password: password, RequestID: "terminal-login"})
			if response.Session != (iamv1.Session{}) || response.Credential.Present() || response.Challenge != nil || response.ChallengeCredential.Present() ||
				response.MustChangePassword || len(tx.sessions) != 0 || len(tx.totpReservations) != 0 {
				t.Fatal("administrator reset instruction created authentication authority")
			}
			if sample.wrongPassword {
				if !errors.Is(err, ErrUnauthenticated) || tx.passwordResetRequirement != nil || len(tx.rejectedAttempts) != 1 {
					t.Fatal("wrong password disclosed age or created terminal evidence", err)
				}
				return
			}
			if sample.failCommit || sample.reason == "UNKNOWN" {
				if !errors.Is(err, ErrUnavailable) || response != (iamv1.LoginResponse{}) {
					t.Fatal("uncommitted/invalid terminal leaked", err)
				}
			} else if err != nil || response.Outcome != iamv1.LoginAdminResetRequired || response.PasswordResetReason != sample.reason || iamv1.ValidateLoginResponse(response) != nil {
				t.Fatal("committed terminal was not returned", err)
			}
			mutation := tx.passwordResetRequirement
			if mutation == nil || mutation.PasswordAttempt == nil || mutation.TOTPAttempt != nil || mutation.VerifiedStep != 0 ||
				mutation.PasswordAttempt.ID == "" || mutation.PasswordAttempt.Purpose != PasswordAttemptLogin ||
				mutation.AuditEvent.Action != auditv1.ActionIAMUserPasswordResetRequired || mutation.AuditEvent.Result != auditv1.ResultDenied ||
				mutation.AuditEvent.Actor.ID != auditv1.ActorID(document.Administrator.ID) || mutation.AuditEvent.Target.ID != string(document.Administrator.ID) ||
				mutation.AuditEvent.RequestID != "terminal-login" || auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
				t.Fatal("terminal omitted its exact password origin or closed denial")
			}
		})
	}
}

func TestChallengePurposeRejectsCrossCeremonyBeforeAttemptReservation(t *testing.T) {
	for _, sample := range []struct{ purpose, step, operation string }{
		{"ENROLLMENT", "ENROLLMENT", "RECOVERY_CONFIRM"},
		{"LOGIN", "ENROLLMENT", "RECOVERY_CONFIRM"},
		{"RECOVERY", "TOTP", "RECOVERY_CODE"},
		{"ENROLLMENT", "TOTP", "RECOVERY_CODE"},
		{"RECOVERY", "ENROLLMENT", "LOGIN"},
		{"ENROLLMENT", "TOTP", "LOGIN"},
		{"", "TOTP", "LOGIN"},
	} {
		t.Run(sample.purpose+"_"+sample.step+"_"+sample.operation, func(t *testing.T) {
			tx := newCoreTransaction()
			service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.Bootstrap(t.Context(), coreBootstrap(t)); err != nil {
				t.Fatal(err)
			}
			issued, err := service.credentials.Issue(authority.CredentialAuthenticationChallenge, "challenge-purpose")
			if err != nil {
				t.Fatal(err)
			}
			tx.challengeLookupDigest = issued.LookupDigest
			tx.challengeCredential = AuthenticationChallengeCredential{AccountID: tx.organization.ID, UserID: tx.principal.ID,
				ID: "challenge-purpose", Purpose: sample.purpose, NextStep: sample.step, VerificationDigest: issued.VerificationDigest}
			if sample.operation == "LOGIN" {
				code, _ := iamv1.NewSecret("123456")
				var response iamv1.LoginResponse
				response, err = service.VerifyAuthenticationChallenge(t.Context(), "challenge-purpose", iamv1.VerifyAuthenticationChallengeRequest{
					RequestID: "request-purpose", ChallengeCredential: issued.Credential, Code: code})
				if response.Credential.Present() || response.ChallengeCredential.Present() || response.Session != (iamv1.Session{}) {
					t.Fatal("cross-purpose challenge returned authentication material")
				}
			} else {
				_, err = service.reserveRecoveryAttempt(t.Context(), "challenge-purpose", issued.Credential, sample.operation)
			}
			want := ErrUnauthenticated
			if sample.purpose == "" {
				want = ErrUnavailable
			}
			if !errors.Is(err, want) || len(tx.totpReservations) != 0 || tx.totpAttemptReads != 0 {
				t.Fatal("another ceremony reached the attempt budget or factor material", err)
			}
		})
	}
}

func TestTOTPCustodyFencesActualLoginAndSessionNotOnlyReadiness(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	request := iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "request-custody"}
	login, err := service.Login(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := tx.ReadTOTPCustody(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"missing-material", "scope", "revision", "digest", "key", "commitment", "unsupported-factor", "database"} {
		t.Run(variant, func(t *testing.T) {
			candidate := *service
			stored := baseline
			stored.Keyset.Keys = append([]TOTPKeyCommitment(nil), baseline.Keyset.Keys...)
			tx.totpCustodyErr = nil
			switch variant {
			case "missing-material":
				candidate.totp = nil
			case "scope":
				stored.Keyset.Scope.InstallationID = "another-installation"
			case "revision":
				stored.Keyset.KeysetRevision++
			case "digest":
				stored.Keyset.ContentDigest = "sha256:" + strings.Repeat("d", 64)
			case "key":
				stored.Keyset.Keys[0].KeyID = "another-key"
			case "commitment":
				stored.Keyset.Keys[0].MaterialCommitment = "sha256:" + strings.Repeat("e", 64)
			case "unsupported-factor":
				stored.HasUnrecognizedAuthenticators = true
			case "database":
				tx.totpCustodyErr = ErrUnavailable
			}
			tx.totpCustody = &stored
			before := tx.attemptSequence
			if _, err := candidate.Login(t.Context(), request); !errors.Is(err, ErrUnavailable) {
				t.Fatal("login was not closed", err)
			}
			if tx.attemptSequence != before || len(tx.sessions) != 1 {
				t.Fatal("failed custody spent a guess or issued another session")
			}
			if _, err := candidate.authenticateSession(t.Context(), tx, login.Credential, tx.now); !errors.Is(err, ErrUnavailable) {
				t.Fatal("existing bearer bypassed custody", err)
			}
			if _, err := candidate.authenticateRoleSession(t.Context(), tx, login.Credential, tx.now); !errors.Is(err, ErrUnavailable) {
				t.Fatal("role authentication bypassed custody", err)
			}
		})
	}
	tx.totpCustody, tx.totpCustodyErr = &baseline, nil
	if _, err := service.authenticateSession(t.Context(), tx, login.Credential, tx.now); err != nil {
		t.Fatal("valid custody rejected existing bearer", err)
	}
}

func (probe passwordEntropyProbe) Read(value []byte) (int, error) {
	if probe.repository.inTransaction {
		probe.testing.Fatal("expensive new-password hashing held a transaction")
	}
	for i := range value {
		value[i] = byte(i + 17)
	}
	return len(value), nil
}

func TestPasswordAttemptsCommitBeforeVerificationAndNeverReuseAStaleResult(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	loginRequest := iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "same-public-id"}
	wrong := loginRequest
	wrong.Password = coreSecret(t, "Wrong-Candidate-Password-86!")
	for range 2 {
		if _, err := service.Login(t.Context(), wrong); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("wrong candidate", err)
		}
	}
	if len(tx.rejectedAttempts) != 2 || tx.rejectedAttempts[0] == tx.rejectedAttempts[1] || len(tx.sessions) != 0 {
		t.Fatal("caller request identity reused a guess or rejection issued a Session")
	}
	// A reservation commit can be unknown. It cannot be treated as admission,
	// and no expensive verifier/final issuing transaction may follow it.
	commits := 0
	repository.afterTransaction = func(err error) error {
		commits++
		if err != nil {
			t.Fatal(err)
		}
		return ErrUnavailable
	}
	if _, err := service.Login(t.Context(), loginRequest); !errors.Is(err, ErrUnavailable) || commits != 1 || len(tx.sessions) != 0 {
		t.Fatal("unknown reservation commit was accepted", err)
	}
	repository.afterTransaction = nil
	current, err := service.Login(t.Context(), loginRequest)
	if err != nil {
		t.Fatal(err)
	}
	service.passwords = authority.NewPasswordHasher(passwordEntropyProbe{t, repository})
	if _, err := service.ChangePassword(t.Context(), current.Credential, iamv1.ChangePasswordRequest{
		CurrentPassword: document.Administrator.Password, NewPassword: coreSecret(t, "After-Reservation-Password-46!"), RequestID: "outside-lock"}); err != nil {
		t.Fatal(err)
	}
	// Moving the slow verifier out must not preserve a once-correct result after
	// a concurrent mutation. The actual SQL generation/status races are PG gates.
	loginRequest.Password = coreSecret(t, "After-Reservation-Password-46!")
	repository.afterTransaction = func(err error) error {
		if len(tx.passwordAttempts) > 0 {
			tx.passwords[tx.principal.ID] = dummyPasswordHash
		}
		return err
	}
	before := len(tx.sessions)
	if _, err := service.Login(t.Context(), loginRequest); !errors.Is(err, ErrUnauthenticated) || len(tx.sessions) != before {
		t.Fatal("stale computed password result issued a Session", err)
	}
}

func TestPasswordWorkHasNoQueueAndPrivateAttemptsCannotSerialize(t *testing.T) {
	service, err := newCoreAuthority(&coreRepository{transaction: newCoreTransaction()}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := service.acquirePasswordWork(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.acquirePasswordWork(t.Context()); !errors.Is(err, ErrOverloaded) {
		t.Fatal("unbounded crypto work", err)
	}
	service.releasePasswordWork()
	if err := service.acquirePasswordWork(t.Context()); err != nil {
		t.Fatal("slot was not released", err)
	}
	service.releasePasswordWork()
	service.releasePasswordWork()
	attempt := PasswordAttempt{PasswordHash: authority.PasswordHash("private-verifier")}
	if encoded, err := json.Marshal(attempt); err == nil || strings.Contains(string(encoded), "private-verifier") || strings.Contains(fmt.Sprintf("%+v %#v", attempt, attempt), "private-verifier") {
		t.Fatal("private attempt exposed the verifier")
	}
}

func TestPasswordChangeRejectsRecentHistoryAndAStalePreparedHead(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "history-login"})
	if err != nil {
		t.Fatal(err)
	}
	service.passwords = authority.NewPasswordHasher(passwordEntropyProbe{t, repository})
	current := document.Administrator.Password
	sequence := 0
	change := func(next iamv1.Secret) error {
		sequence++
		_, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{
			CurrentPassword: current, NewPassword: next, RequestID: fmt.Sprintf("history-change-%d", sequence)})
		if err == nil {
			current = next
		}
		return err
	}
	if err := change(coreSecret(t, "History-First-Replacement-93!")); err != nil {
		t.Fatal(err)
	}
	beforeHash, beforeVersion := tx.passwords[tx.principal.ID], tx.principal.ResourceVersion
	if err := change(document.Administrator.Password); !errors.Is(err, ErrInvalidArgument) ||
		tx.passwords[tx.principal.ID] != beforeHash || tx.principal.ResourceVersion != beforeVersion ||
		len(tx.passwordHistories[tx.principal.ID]) != 1 || len(tx.rejectedAttempts) != 1 {
		t.Fatal("recent password reuse was accepted, mutated state or left its reservation live", err)
	}
	if err := change(coreSecret(t, "History-Second-Replacement-94!")); err != nil {
		t.Fatal("rejected replacement prevented a new bounded attempt", err)
	}
	// Default one means one retired password, not every retained verifier.
	if err := change(document.Administrator.Password); err != nil {
		t.Fatal("history outside the selected window became an extra rule", err)
	}
	beforeHash, beforeVersion = tx.passwords[tx.principal.ID], tx.principal.ResourceVersion
	prepared := false
	repository.afterTransaction = func(err error) error {
		if !prepared && err == nil {
			prepared = true
			// A corrupt/stale read is not a new authorization. The final
			// comparison must reject it even if the current hash is unchanged.
			tx.passwordHistories[tx.principal.ID] = []authority.PasswordHash{dummyPasswordHash}
		}
		return err
	}
	if err := change(coreSecret(t, "History-Final-Replacement-95!")); !errors.Is(err, ErrUnauthenticated) ||
		tx.passwords[tx.principal.ID] != beforeHash || tx.principal.ResourceVersion != beforeVersion {
		t.Fatal("stale prepared history changed a credential", err)
	}
}

func TestPasswordInputRequirementsBindActionTargetAndLiveSettings(t *testing.T) {
	ctx := t.Context()
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(ctx, document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(ctx, iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "editor-login"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(action iamv1.Action, target string, want iamv1.PasswordInputRequirements, failure error) {
		t.Helper()
		actual, err := service.PasswordInputRequirements(ctx, login.Credential, action, target, "editor-read")
		if !errors.Is(err, failure) || actual != want {
			t.Fatalf("unexpected rules for %s, %q: %+v %v", action, target, actual, err)
		}
	}
	var none iamv1.PasswordInputRequirements
	check(iamv1.ActionIAMUserCreate, "", none, ErrForbidden)
	if _, err := service.ChangePassword(ctx, login.Credential, iamv1.ChangePasswordRequest{
		CurrentPassword: document.Administrator.Password, NewPassword: coreSecret(t, "User-Input-Requirements-93!"), RequestID: "editor-login-change",
	}); err != nil {
		t.Fatal(err)
	}
	check(iamv1.ActionIAMUserRead, "target", none, ErrInvalidArgument)
	check(iamv1.ActionIAMAccountCreate, "another", none, ErrInvalidArgument)
	check(iamv1.ActionIAMUserCreate, "another", none, ErrInvalidArgument)
	check(iamv1.ActionIAMUserPasswordReset, "", none, ErrInvalidArgument)
	check(iamv1.ActionIAMAccountRootCredentialsRecover, "bad/id", none, ErrInvalidArgument)
	product := iamv1.PasswordInputRequirements{APIVersion: iamv1.APIVersion, Kind: "PasswordInputRequirements",
		MinimumLength: 15, MaximumLength: 128, MaximumUTF8Bytes: 512}
	check(iamv1.ActionIAMAccountCreate, "", product, nil)
	config := iamv1.AccountPasswordSettings{MinimumLength: 28, RequireLowercase: true, RequireUppercase: true,
		RequireDigit: true, RequireSymbol: true, HistoryCount: 24, MaxAgeDays: 90, ExpiryMode: iamv1.PasswordExpiryAdminReset}
	expected := product
	expected.MinimumLength = 28
	expected.RequireLowercase, expected.RequireUppercase, expected.RequireDigit, expected.RequireSymbol = true, true, true, true
	version := uint64(2)
	tx.userCreationSettings = func(AccountRead) (iamv1.AccountPasswordSettings, uint64, error) {
		return config, version, nil
	}
	check(iamv1.ActionIAMUserCreate, "", expected, nil)
	version = 0
	check(iamv1.ActionIAMUserCreate, "", none, ErrUnavailable)
	tx.passwordTargetSettings = func(read AccountRead, action iamv1.Action, id string) (iamv1.AccountPasswordSettings, error) {
		if read.AccountID != login.Session.AccountID || read.ActorSessionID != login.Session.ID ||
			read.ActorPrincipalID != login.Session.PrincipalID || read.DecisionID == "" {
			t.Fatal("management read omitted actor or authorization binding")
		}
		switch {
		case action == iamv1.ActionIAMUserPasswordReset && id == "member":
			return config, nil
		case action == iamv1.ActionIAMAccountRootCredentialsRecover && id == "tenant":
			return authority.DefaultPasswordSettings(), nil
		case action == iamv1.ActionIAMAccountRootCredentialsRecover && id == "malformed":
			return config, nil
		default:
			return config, ErrForbidden
		}
	}
	check(iamv1.ActionIAMAccountRootCredentialsRecover, "tenant", product, nil)
	check(iamv1.ActionIAMAccountRootCredentialsRecover, "malformed", none, ErrUnavailable)
	check(iamv1.ActionIAMUserPasswordReset, "member", expected, nil)
	check(iamv1.ActionIAMUserPasswordReset, "unknown", none, ErrForbidden)
	config.MinimumLength = 14
	check(iamv1.ActionIAMUserPasswordReset, "member", none, ErrUnavailable)
}

func TestUserCreationUsesAccountRulesOutsideTheTransaction(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "creation-rules-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: document.Administrator.Password,
		NewPassword: coreSecret(t, "Creation-Actor-Password-74!"), RequestID: "creation-rules-password"}); err != nil {
		t.Fatal(err)
	}
	rules := iamv1.AccountPasswordSettings{ExpiryMode: iamv1.PasswordExpiryChange, MinimumLength: 28, RequireDigit: true, HistoryCount: 24}
	prepared := false
	tx.userCreationSettings = func(read AccountRead) (iamv1.AccountPasswordSettings, uint64, error) {
		prepared = true
		return rules, 7, nil
	}
	service.passwords = authority.NewPasswordHasher(passwordEntropyProbe{t, repository})
	request := iamv1.CreateUserRequest{LoginName: "rules.target", DisplayName: "Rules target", RequestID: "rules-create",
		InitialPassword: coreSecret(t, "short but baseline valid 7")}
	before := len(tx.users)
	if _, err := service.CreateUser(t.Context(), login.Credential, request); !errors.Is(err, ErrInvalidArgument) || len(tx.users) != before {
		t.Fatal("creation ignored the current Account length rule", err)
	}
	request.InitialPassword = coreSecret(t, "a sufficiently long passphrase without digits")
	if _, err := service.CreateUser(t.Context(), login.Credential, request); !errors.Is(err, ErrInvalidArgument) || len(tx.users) != before {
		t.Fatal("creation ignored explicit Account composition", err)
	}
	request.InitialPassword = coreSecret(t, "a sufficiently long passphrase with 7")
	repository.afterTransaction = func(err error) error { return ErrUnavailable }
	if _, err := service.CreateUser(t.Context(), login.Credential, request); !errors.Is(err, ErrUnavailable) || len(tx.users) != before {
		t.Fatal("unknown preparation produced a user", err)
	}
	repository.afterTransaction = func(err error) error {
		if prepared && err == nil {
			tx.profileErr = ErrUnavailable
		}
		return err
	}
	if _, err := service.CreateUser(t.Context(), login.Credential, request); !errors.Is(err, ErrUnavailable) || len(tx.users) != before {
		t.Fatal("creation reused an earlier authorization after preparation", err)
	}
	repository.afterTransaction, tx.profileErr = nil, nil
	created, err := service.CreateUser(t.Context(), login.Credential, request)
	if err != nil || created.LoginName != request.LoginName || tx.userCreationMutation == nil || tx.userCreationMutation.ExpectedSettingsVersion != 7 {
		t.Fatal("creation lost its exact rule version", err)
	}
	if tx.userCreationMutation.ActorSessionID != login.Session.ID || tx.userCreationMutation.BoundaryID != "" ||
		tx.userCreationMutation.BoundaryPolicyID != "" || tx.userCreationMutation.BoundaryPolicyResourceVersion != 0 {
		t.Fatal("explicit Root null acquired an implicit permission boundary")
	}
	request.LoginName, request.RequestID = "rules.bounded", "rules-create-bounded"
	request.PermissionBoundary = &iamv1.CreateUserPermissionBoundary{
		PolicyID: iamv1.SystemPolicyPaaSViewer, PolicyResourceVersion: 1,
	}
	created, err = service.CreateUser(t.Context(), login.Credential, request)
	if err != nil || created.LoginName != request.LoginName || tx.userCreationMutation == nil ||
		tx.userCreationMutation.ActorSessionID != login.Session.ID ||
		tx.userCreationMutation.BoundaryID == "" ||
		tx.userCreationMutation.BoundaryPolicyID != request.PermissionBoundary.PolicyID ||
		tx.userCreationMutation.BoundaryPolicyResourceVersion != request.PermissionBoundary.PolicyResourceVersion {
		t.Fatal("creation lost its exact atomic boundary selection", err)
	}
}

func TestAdministratorPasswordResetPreparesOutsideLocksAndRechecksAuthority(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "reset-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: document.Administrator.Password,
		NewPassword: coreSecret(t, "Reset-Actor-Password-73!"), RequestID: "reset-actor-change"}); err != nil {
		t.Fatal(err)
	}
	current, recent, replacement := coreSecret(t, "Reset-Target-Current-85!"), coreSecret(t, "Reset-Target-History-86!"), coreSecret(t, "Reset-Target-Replacement-87!")
	user, err := service.CreateUser(t.Context(), login.Credential, iamv1.CreateUserRequest{LoginName: "reset.target", DisplayName: "Reset target", InitialPassword: current, RequestID: "reset-target-create"})
	if err != nil {
		t.Fatal(err)
	}
	historyHash, err := service.passwords.Hash(recent)
	if err != nil {
		t.Fatal(err)
	}
	material := PasswordReplacementMaterial{PasswordHash: tx.passwords[user.ID], CredentialGeneration: 2,
		PasswordHistory: []authority.PasswordHash{historyHash}, HistoryDigest: "sha256:" + strings.Repeat("b", 64),
		PasswordSettings: authority.DefaultPasswordSettings(), SettingsVersion: 1}
	prepared, writes := false, 0
	tx.passwordResetRead = func(read AccountRead, target iamv1.PrincipalID, version uint64) (PasswordReplacementMaterial, error) {
		if read.AccountID != user.AccountID || read.ActorPrincipalID != tx.principal.ID || read.ActorSessionID != login.Session.ID ||
			target != user.ID || version != user.ResourceVersion || read.DecisionID == "" {
			t.Fatal("password material read was not bound to the authorized original target")
		}
		prepared = true
		return material, nil
	}
	tx.userChange = func(mutation UserChange) (iamv1.User, error) {
		if !prepared || mutation.ExpectedPassword == nil || mutation.ExpectedPassword.PasswordHash != material.PasswordHash ||
			mutation.ExpectedPassword.CredentialGeneration != material.CredentialGeneration || mutation.ExpectedPassword.HistoryDigest != material.HistoryDigest ||
			!slices.Equal(mutation.ExpectedPassword.PasswordHistory, material.PasswordHistory) ||
			mutation.AccountID != user.AccountID || mutation.ActorSessionID != login.Session.ID ||
			mutation.PrincipalID != user.ID || mutation.Status != nil || mutation.PasswordHash == nil {
			t.Fatal("final reset lost exact preparation")
		}
		matches, err := authority.NewPasswordHasher(nil).Verify(replacement, *mutation.PasswordHash)
		if err != nil || !matches {
			t.Fatal("final reset did not carry the actual newly computed verifier")
		}
		writes++
		return user, nil
	}
	service.passwords = authority.NewPasswordHasher(passwordEntropyProbe{t, repository})
	request := iamv1.ResetUserPasswordRequest{InitialPassword: replacement, ResourceVersion: user.ResourceVersion, RequestID: "reset-request"}
	for _, secret := range []iamv1.Secret{current, recent} {
		request.InitialPassword = secret
		if _, err := service.ResetUserPassword(t.Context(), login.Credential, user.ID, request); !errors.Is(err, ErrInvalidArgument) || writes != 0 {
			t.Fatal("reset accepted current/recent password", err)
		}
	}
	request.InitialPassword = replacement
	prepared = false
	repository.afterTransaction = func(err error) error { return ErrUnavailable }
	if _, err := service.ResetUserPassword(t.Context(), login.Credential, user.ID, request); !errors.Is(err, ErrUnavailable) || writes != 0 {
		t.Fatal("unknown preparation committed a reset", err)
	}
	repository.afterTransaction = func(err error) error {
		if prepared && err == nil {
			tx.profileErr = ErrUnavailable
		}
		return err
	}
	if _, err := service.ResetUserPassword(t.Context(), login.Credential, user.ID, request); !errors.Is(err, ErrUnavailable) || writes != 0 {
		t.Fatal("reset reused past authority after preparation", err)
	}
	repository.afterTransaction, tx.profileErr = nil, nil
	if _, err := service.ResetUserPassword(t.Context(), login.Credential, user.ID, request); err != nil || writes != 1 {
		t.Fatal("valid prepared reset failed", err)
	}
	if encoded, err := json.Marshal(material); err == nil || len(encoded) != 0 || strings.Contains(fmt.Sprintf("%+v %#v", material, material), string(material.PasswordHash)) {
		t.Fatal("password preparation was serializable")
	}
}

func TestPasswordResetCompletionUsesCurrentActorAndOnlyOriginalHistory(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "reset-history-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: document.Administrator.Password,
		NewPassword: coreSecret(t, "Reset-History-Actor-Password-73!"), RequestID: "reset-history-change"}); err != nil {
		t.Fatal(err)
	}
	// No target USER or password material exists in this fake. Historical
	// lookup must not consult a mutable target or call either reset phase.
	original := iamv1.UserPasswordResetCompletion{APIVersion: iamv1.APIVersion, Kind: "UserPasswordResetCompletion",
		AccountID: tx.organization.ID, ActorPrincipalID: tx.principal.ID, UserID: "reset-history-target", RequestID: "reset-original",
		ExpectedResourceVersion: 4, ResultingResourceVersion: 5, EventID: "reset-original-event", OccurredAt: tx.now.Add(-time.Minute)}
	reads := 0
	result, readErr := original, error(nil)
	tx.passwordResetCompletionRead = func(read AccountRead, target iamv1.PrincipalID, command string, version uint64) (iamv1.UserPasswordResetCompletion, error) {
		reads++
		if !repository.inTransaction || read.AccountID != original.AccountID || read.ActorPrincipalID != original.ActorPrincipalID ||
			read.DecisionID == "" || target != original.UserID || command != original.RequestID || version != 4 {
			t.Fatal("completion lookup lost its credential-derived exact scope")
		}
		decision := tx.authorizations[len(tx.authorizations)-1].Decision
		if !decision.Allowed || decision.Action != iamv1.ActionIAMUserPasswordReset || decision.Resource.Kind != iamv1.ResourceUser || decision.Resource.ID != string(target) {
			t.Fatal("completion lookup reused unrelated authority")
		}
		return result, readErr
	}
	query := func() (iamv1.UserPasswordResetCompletion, error) {
		return service.UserPasswordResetCompletion(t.Context(), login.Credential, original.UserID, original.RequestID, 4, "read-original")
	}
	if got, err := query(); err != nil || got != original {
		t.Fatal("exact historical completion failed", err)
	}
	for _, mutate := range []func(*iamv1.UserPasswordResetCompletion){
		func(v *iamv1.UserPasswordResetCompletion) { v.AccountID = "other-account" },
		func(v *iamv1.UserPasswordResetCompletion) { v.ActorPrincipalID = "other-actor" },
		func(v *iamv1.UserPasswordResetCompletion) { v.UserID = "other-target" },
		func(v *iamv1.UserPasswordResetCompletion) { v.RequestID = "other-command" },
		func(v *iamv1.UserPasswordResetCompletion) {
			v.ExpectedResourceVersion, v.ResultingResourceVersion = 5, 6
		},
		func(v *iamv1.UserPasswordResetCompletion) { v.OccurredAt = tx.now.Add(time.Second) },
	} {
		result = original
		mutate(&result)
		if got, err := query(); !errors.Is(err, ErrUnavailable) || got != (iamv1.UserPasswordResetCompletion{}) {
			t.Fatal("unbound history escaped", err)
		}
	}
	result, readErr = original, ErrUserPasswordResetCompletionNotFound
	if got, err := query(); !errors.Is(err, ErrUserPasswordResetCompletionNotFound) || got != (iamv1.UserPasswordResetCompletion{}) {
		t.Fatal("missing history was invented", err)
	}
	readErr = nil
	repository.afterTransaction = func(error) error { return ErrUnavailable }
	if got, err := query(); !errors.Is(err, ErrUnavailable) || got != (iamv1.UserPasswordResetCompletion{}) {
		t.Fatal("unknown transaction exposed a completion", err)
	}
	repository.afterTransaction = nil
	before := reads
	tx.profileErr = ErrUnavailable
	if _, err := query(); !errors.Is(err, ErrUnavailable) || reads != before {
		t.Fatal("unavailable current authority read history", err)
	}
	tx.profileErr = nil
	principal := tx.users[tx.principal.ID]
	principal.MustChangePassword = true
	tx.users[principal.ID] = principal
	if _, err := query(); !errors.Is(err, ErrForbidden) || reads != before {
		t.Fatal("temporary session read reset history", err)
	}
	for digest, binding := range tx.sessions {
		binding.Subject.Session.Status = iamv1.SessionRevoked
		tx.sessions[digest] = binding
	}
	if _, err := query(); !errors.Is(err, ErrUnauthenticated) || reads != before {
		t.Fatal("revoked session read reset history", err)
	}
}

func TestUserManagementCompletionUsesCurrentActorAuthorityAndExactHistory(t *testing.T) {
	for _, sample := range []struct {
		operation iamv1.UserManagementOperation
		action    iamv1.Action
		status    iamv1.PrincipalStatus
	}{
		{iamv1.UserManagementUpdate, iamv1.ActionIAMUserUpdate, iamv1.PrincipalActive},
		{iamv1.UserManagementSetStatus, iamv1.ActionIAMUserSetStatus, iamv1.PrincipalDisabled},
	} {
		t.Run(string(sample.operation), func(t *testing.T) {
			tx := newCoreTransaction()
			repository := &coreRepository{transaction: tx}
			service, err := newCoreAuthority(repository, Config{})
			if err != nil {
				t.Fatal(err)
			}
			document := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), document); err != nil {
				t.Fatal(err)
			}
			login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "user-history-login"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: document.Administrator.Password,
				NewPassword: coreSecret(t, "User-History-Actor-Password-73!"), RequestID: "user-history-change"}); err != nil {
				t.Fatal(err)
			}
			occurred := tx.now.Add(-time.Minute)
			original := iamv1.UserManagementCompletion{APIVersion: iamv1.APIVersion, Kind: "UserManagementCompletion",
				AccountID: tx.organization.ID, ActorPrincipalID: tx.principal.ID, Operation: sample.operation,
				UserID: "user-history-target", CommandRequestID: "user-original", ExpectedResourceVersion: 4,
				Result: iamv1.User{APIVersion: iamv1.APIVersion, Kind: "User", ID: "user-history-target", AccountID: tx.organization.ID,
					LoginName: "member", DisplayName: "Member", Status: sample.status, ResourceVersion: 5,
					CreatedAt: occurred.Add(-time.Hour), UpdatedAt: occurred}, EventID: "user-original-event", OccurredAt: occurred}
			reads := 0
			result, readErr := original, error(nil)
			tx.userManagementCompletionRead = func(read AccountRead, target iamv1.PrincipalID, operation iamv1.UserManagementOperation,
				command string, version uint64) (iamv1.UserManagementCompletion, error) {
				reads++
				if !repository.inTransaction || read.AccountID != original.AccountID || read.ActorPrincipalID != original.ActorPrincipalID ||
					read.DecisionID == "" || target != original.UserID || operation != sample.operation || command != original.CommandRequestID || version != 4 {
					t.Fatal("user completion lookup lost its credential-derived exact scope")
				}
				decision := tx.authorizations[len(tx.authorizations)-1].Decision
				if !decision.Allowed || decision.Action != sample.action || decision.Resource.Kind != iamv1.ResourceUser || decision.Resource.ID != string(target) {
					t.Fatal("user completion lookup reused unrelated authority")
				}
				return result, readErr
			}
			query := func() (iamv1.UserManagementCompletion, error) {
				return service.UserManagementCompletion(t.Context(), login.Credential, original.UserID, sample.operation,
					original.CommandRequestID, 4, "read-original")
			}
			if got, err := query(); err != nil || got != original {
				t.Fatal("exact user management completion failed", err)
			}
			for _, mutate := range []func(*iamv1.UserManagementCompletion){
				func(v *iamv1.UserManagementCompletion) { v.AccountID = "other-account" },
				func(v *iamv1.UserManagementCompletion) { v.ActorPrincipalID = "other-actor" },
				func(v *iamv1.UserManagementCompletion) { v.Operation = "OTHER" },
				func(v *iamv1.UserManagementCompletion) { v.UserID = "other-target" },
				func(v *iamv1.UserManagementCompletion) { v.CommandRequestID = "other-command" },
				func(v *iamv1.UserManagementCompletion) { v.ExpectedResourceVersion++ },
				func(v *iamv1.UserManagementCompletion) { v.OccurredAt = tx.now.Add(time.Second) },
			} {
				result = original
				mutate(&result)
				if got, err := query(); !errors.Is(err, ErrUnavailable) || got != (iamv1.UserManagementCompletion{}) {
					t.Fatal("unbound user history escaped", err)
				}
			}
			result, readErr = original, ErrUserManagementCompletionNotFound
			if got, err := query(); !errors.Is(err, ErrUserManagementCompletionNotFound) || got != (iamv1.UserManagementCompletion{}) {
				t.Fatal("missing user history was invented", err)
			}
			readErr = nil
			repository.afterTransaction = func(error) error { return ErrUnavailable }
			if got, err := query(); !errors.Is(err, ErrUnavailable) || got != (iamv1.UserManagementCompletion{}) {
				t.Fatal("unknown transaction exposed a user completion", err)
			}
			repository.afterTransaction = nil
			before := reads
			tx.profileErr = ErrUnavailable
			if _, err := query(); !errors.Is(err, ErrUnavailable) || reads != before {
				t.Fatal("unavailable current authority read user history", err)
			}
		})
	}
}

func TestAccountLifecycleCompletionUsesCurrentActorAuthorityAndExactHistory(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "account-history-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: document.Administrator.Password,
		NewPassword: coreSecret(t, "Account-History-Actor-Password-83!"), RequestID: "account-history-change"}); err != nil {
		t.Fatal(err)
	}
	base := iamv1.AccountLifecycleCompletion{APIVersion: iamv1.APIVersion, Kind: "AccountLifecycleCompletion",
		ActorAccountID: tx.organization.ID, ActorPrincipalID: tx.principal.ID, AccountID: "account-target",
		CommandRequestID: "account-command", ExpectedResourceVersion: 7, ResultingResourceVersion: 8,
		Status: iamv1.AccountDisabled, EventID: "account-event", OccurredAt: tx.now.Add(-time.Minute)}
	cases := []struct {
		operation iamv1.AccountLifecycleOperation
		version   uint64
		action    iamv1.Action
		resource  iamv1.ResourceReference
		mode      iamv1.AuthorizationResourceMode
		usage     iamv1.AuthorizationCollectionUsage
		prepare   func(*iamv1.AccountLifecycleCompletion)
	}{
		{iamv1.AccountLifecycleCreate, 0, iamv1.ActionIAMAccountCreate,
			iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: "collection"}, iamv1.AuthorizationResourceCollection,
			iamv1.AuthorizationCollectionCreate, func(v *iamv1.AccountLifecycleCompletion) {
				v.ExpectedResourceVersion, v.ResultingResourceVersion = 0, 1
				v.Status, v.RootPrincipalID = iamv1.AccountActive, "root-target"
			}},
		{iamv1.AccountLifecycleSetStatus, 7, iamv1.ActionIAMAccountSetStatus,
			iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: "account-target"}, iamv1.AuthorizationResourceInstance, "", nil},
		{iamv1.AccountLifecycleRecoverRootCredentials, 7, iamv1.ActionIAMAccountRootCredentialsRecover,
			iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: "account-target"}, iamv1.AuthorizationResourceInstance, "",
			func(v *iamv1.AccountLifecycleCompletion) {
				v.Status, v.RootPrincipalID = iamv1.AccountActive, "root-target"
			}},
	}
	for _, sample := range cases {
		t.Run(string(sample.operation), func(t *testing.T) {
			original := base
			original.Operation, original.ExpectedResourceVersion, original.ResultingResourceVersion = sample.operation, sample.version, sample.version+1
			if sample.prepare != nil {
				sample.prepare(&original)
			}
			result, readErr, reads := original, error(nil), 0
			tx.accountLifecycleCompletionRead = func(read AccountRead, target iamv1.AccountID, operation iamv1.AccountLifecycleOperation,
				command string, version uint64) (iamv1.AccountLifecycleCompletion, error) {
				reads++
				if !repository.inTransaction || read.AccountID != original.ActorAccountID || read.ActorPrincipalID != original.ActorPrincipalID ||
					read.DecisionID == "" || target != original.AccountID || operation != sample.operation || command != original.CommandRequestID || version != sample.version {
					t.Fatal("completion lookup lost its credential-derived exact scope")
				}
				decision := tx.authorizations[len(tx.authorizations)-1].Decision
				if !decision.Allowed || decision.Action != sample.action || decision.Resource != sample.resource ||
					decision.ResourceMode != sample.mode || decision.CollectionUsage != sample.usage {
					t.Fatal("completion lookup reused unrelated authority")
				}
				return result, readErr
			}
			query := func() (iamv1.AccountLifecycleCompletion, error) {
				return service.AccountLifecycleCompletion(t.Context(), login.Credential, original.AccountID, sample.operation,
					original.CommandRequestID, sample.version, "read-account-history")
			}
			if got, err := query(); err != nil || got != original {
				t.Fatal("exact account lifecycle completion failed", err)
			}
			for _, mutate := range []func(*iamv1.AccountLifecycleCompletion){
				func(v *iamv1.AccountLifecycleCompletion) { v.ActorAccountID = "other-account" },
				func(v *iamv1.AccountLifecycleCompletion) { v.ActorPrincipalID = "other-actor" },
				func(v *iamv1.AccountLifecycleCompletion) { v.AccountID = "other-target" },
				func(v *iamv1.AccountLifecycleCompletion) { v.CommandRequestID = "other-command" },
				func(v *iamv1.AccountLifecycleCompletion) { v.ExpectedResourceVersion++ },
				func(v *iamv1.AccountLifecycleCompletion) { v.OccurredAt = tx.now.Add(time.Second) },
			} {
				result = original
				mutate(&result)
				if got, err := query(); !errors.Is(err, ErrUnavailable) || got != (iamv1.AccountLifecycleCompletion{}) {
					t.Fatal("unbound account history escaped", err)
				}
			}
			result, readErr = original, ErrAccountLifecycleCompletionNotFound
			if got, err := query(); !errors.Is(err, ErrAccountLifecycleCompletionNotFound) || got != (iamv1.AccountLifecycleCompletion{}) {
				t.Fatal("missing account history was invented", err)
			}
			before := reads
			tx.profileErr = ErrUnavailable
			if _, err := query(); !errors.Is(err, ErrUnavailable) || reads != before {
				t.Fatal("unavailable current authority read account history", err)
			}
			tx.profileErr = nil
		})
	}
}

func TestRootPasswordRecoveryPreservesPreparedIdentityAndCurrentAuthority(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: document.Administrator.Password, RequestID: "root-recover-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: document.Administrator.Password,
		NewPassword: coreSecret(t, "Root-Recovery-Actor-Password-73!"), RequestID: "root-recover-actor-change"}); err != nil {
		t.Fatal(err)
	}
	current, recent := coreSecret(t, "Root-Recovery-Current-85!"), coreSecret(t, "Root-Recovery-History-86!")
	currentHash, err := service.passwords.Hash(current)
	if err != nil {
		t.Fatal(err)
	}
	historyHash, err := service.passwords.Hash(recent)
	if err != nil {
		t.Fatal(err)
	}
	material := PasswordReplacementMaterial{PasswordHash: currentHash, CredentialGeneration: 3,
		PasswordHistory: []authority.PasswordHash{historyHash}, HistoryDigest: "sha256:" + strings.Repeat("c", 64)}
	root := iamv1.RootIdentity{PrincipalID: "root-target", LoginName: "root.target"}
	target := iamv1.AccountID("root-recovery-target")
	prepared, writes := false, 0
	tx.rootPasswordRead = func(read AccountRead, account iamv1.AccountID, version uint64) (iamv1.RootIdentity, PasswordReplacementMaterial, error) {
		if read.AccountID != tx.organization.ID || read.ActorPrincipalID != tx.principal.ID || account != target || version != 7 || read.DecisionID == "" {
			t.Fatal("root preparation did not retain the actor/target authority boundary")
		}
		prepared = true
		return root, material, nil
	}
	tx.rootCredentialRecovery = func(mutation RootCredentialRecovery) (iamv1.Account, error) {
		if !prepared || mutation.ActorAccountID != tx.organization.ID || mutation.AccountID != target || mutation.PrincipalID != root.PrincipalID ||
			mutation.ExpectedPassword.PasswordHash != material.PasswordHash || mutation.ExpectedPassword.CredentialGeneration != material.CredentialGeneration ||
			mutation.ExpectedPassword.HistoryDigest != material.HistoryDigest || !slices.Equal(mutation.ExpectedPassword.PasswordHistory, material.PasswordHistory) ||
			mutation.AuditEvent.Target.TenantID != auditv1.TenantID(target) || mutation.AuditEvent.Target.ID != string(root.PrincipalID) {
			t.Fatal("root finalization lost exact target/preparation")
		}
		writes++
		return iamv1.Account{ID: target, RootIdentity: root}, nil
	}
	service.passwords = authority.NewPasswordHasher(passwordEntropyProbe{t, repository})
	request := iamv1.RecoverRootCredentialsRequest{InitialPassword: current, ResourceVersion: 7, RequestID: "root-recover-intent"}
	for _, secret := range []iamv1.Secret{current, recent} {
		request.InitialPassword = secret
		if _, err := service.RecoverRootCredentials(t.Context(), login.Credential, target, request); !errors.Is(err, ErrInvalidArgument) || writes != 0 {
			t.Fatal("root recovery bypassed current/recent history", err)
		}
	}
	request.InitialPassword = coreSecret(t, "Root-Recovery-Replacement-87!")
	repository.afterTransaction = func(error) error { return ErrUnavailable }
	if _, err := service.RecoverRootCredentials(t.Context(), login.Credential, target, request); !errors.Is(err, ErrUnavailable) || writes != 0 {
		t.Fatal("unknown preparation admitted root recovery", err)
	}
	repository.afterTransaction = func(err error) error {
		if prepared && err == nil {
			tx.profileErr = ErrUnavailable
		}
		return err
	}
	if _, err := service.RecoverRootCredentials(t.Context(), login.Credential, target, request); !errors.Is(err, ErrUnavailable) || writes != 0 {
		t.Fatal("root recovery reused old authority", err)
	}
	repository.afterTransaction, tx.profileErr = nil, nil
	if _, err := service.RecoverRootCredentials(t.Context(), login.Credential, target, request); err != nil || writes != 1 {
		t.Fatal("valid root recovery preparation failed", err)
	}
}

func TestTOTPRemovalWorkflowKeepsCallerAndDoesNotExposeUncertainCompletion(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	mail := iamv1.EmailVerificationKeyring{APIVersion: iamv1.APIVersion, Kind: "EmailVerificationKeyring", Purpose: iamv1.EmailVerificationWrappingPurpose,
		Scope:          iamv1.SecurityMailInstallationScope{InstallationID: coreTOTPKeyring().Scope.InstallationID, BootstrapDigest: coreTOTPKeyring().Scope.BootstrapDigest},
		KeysetRevision: 1, ActiveKeyID: "mail-test", Keys: []iamv1.EmailVerificationWrappingKey{{KeyID: "mail-test", FormatVersion: 1,
			KeyMaterial: coreSecret(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x37}, 32)))}}}
	service, err := newCoreAuthority(repository, Config{EmailVerificationKeyring: &mail})
	if err != nil {
		t.Fatal(err)
	}
	registration := service.email.Registration()
	tx.emailKeyset = &registration
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "remove-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password,
		NewPassword: coreSecret(t, "Removal-Current-Password-92!"), RequestID: "remove-initial-password"}); err != nil {
		t.Fatal(err)
	}
	request := iamv1.RemoveTOTPRequest{RequestID: "remove-original", StepUpID: "remove-proof", ExpectedFactorRevision: 2}
	// This fake proves workflow/port checks, not database eligibility. Protected
	// identities, proof consumption and rollback are exercised with real PG.
	for _, scenario := range []string{"applied", "replay", "wrong-request", "wrong-revision", "wrong-id", "replay-transition", "storage-denied", "unknown-commit"} {
		t.Run(scenario, func(t *testing.T) {
			repository.afterTransaction = nil
			tx.removalEffect = func(mutation AuthenticatorRemovalMutation) (iamv1.RemoveTOTPResponse, error) {
				if !repository.inTransaction || mutation.Session.ID != login.Session.ID || mutation.Request != request ||
					mutation.AuditEvent.Action != auditv1.ActionIAMAuthenticatorRemoved || mutation.AuditEvent.Actor.Type != auditv1.ActorUser ||
					string(mutation.AuditEvent.Actor.ID) != string(login.Session.PrincipalID) || mutation.AuditEvent.Target.ID != string(login.Session.PrincipalID) ||
					string(mutation.AuditEvent.TenantID) != string(login.Session.AccountID) || mutation.AuditEvent.RequestID != request.RequestID {
					t.Fatal("removal changed the actual authenticated subject or command")
				}
				result := iamv1.RemoveTOTPResponse{Outcome: "APPLIED", NextStep: "REAUTHENTICATE", Removal: iamv1.AuthenticatorRemoval{
					APIVersion: iamv1.APIVersion, Kind: "AuthenticatorRemoval", ID: mutation.ID, RequestID: request.RequestID,
					FactorID: "factor-original", FactorRevision: 3, RemovedAt: tx.now}}
				switch scenario {
				case "replay":
					result.Outcome, result.NextStep, result.Removal.ID = "EQUAL_REPLAY", "", "old-completion"
				case "wrong-request":
					result.Removal.RequestID = "other-command"
				case "wrong-revision":
					result.Removal.FactorRevision = 4
				case "wrong-id":
					result.Removal.ID = "other-completion"
				case "replay-transition":
					result.Outcome = "EQUAL_REPLAY"
				case "storage-denied":
					return result, ErrUnauthenticated
				}
				return result, nil
			}
			if scenario == "unknown-commit" {
				repository.afterTransaction = func(error) error { return ErrUnavailable }
			}
			result, err := service.RemoveTOTP(t.Context(), login.Credential, request)
			want := error(ErrUnavailable)
			if scenario == "applied" || scenario == "replay" {
				want = nil
			} else if scenario == "storage-denied" {
				want = ErrUnauthenticated
			}
			if !errors.Is(err, want) || (want != nil && result != (iamv1.RemoveTOTPResponse{})) || (want == nil && iamv1.ValidateRemoveTOTPResponse(result) != nil) {
				t.Fatal("untrusted or uncertain removal was disclosed", err)
			}
		})
	}
}

func TestTOTPReplacementStartKeepsOriginalCallerProofAndOneTimeMaterial(t *testing.T) {
	// These exercise workflow/port boundaries only. MFA eligibility, atomic
	// proof consumption and survival of the old factor require the PG gate.
	for _, scenario := range []string{"applied", "replay", "wrong-purpose", "wrong-request", "wrong-proof", "unproved",
		"revoked", "generation", "first-commit-unknown", "final-commit-unknown", "storage-denied", "other-factor",
		"initial-projection", "renewed-deadline", "different-request", "different-revision", "consumed-new-factor"} {
		t.Run(scenario, func(t *testing.T) {
			tx := newCoreTransaction()
			repository := &coreRepository{transaction: tx}
			material := coreSecret(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x37}, 32)))
			mail := iamv1.EmailVerificationKeyring{APIVersion: iamv1.APIVersion, Kind: "EmailVerificationKeyring", Purpose: iamv1.EmailVerificationWrappingPurpose,
				Scope:          iamv1.SecurityMailInstallationScope{InstallationID: coreTOTPKeyring().Scope.InstallationID, BootstrapDigest: coreTOTPKeyring().Scope.BootstrapDigest},
				KeysetRevision: 1, ActiveKeyID: "mail-test", Keys: []iamv1.EmailVerificationWrappingKey{{KeyID: "mail-test", FormatVersion: 1, KeyMaterial: material}}}
			service, err := newCoreAuthority(repository, Config{EmailVerificationKeyring: &mail})
			if err != nil {
				t.Fatal(err)
			}
			registration := service.email.Registration()
			tx.emailKeyset = &registration
			bootstrap := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
				t.Fatal(err)
			}
			login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "replace-login"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password,
				NewPassword: coreSecret(t, "Replacement-Current-Password-82!"), RequestID: "replace-initial-password"}); err != nil {
				t.Fatal(err)
			}
			request := iamv1.StartTOTPReplacementRequest{RequestID: "replace-original", StepUpID: "replace-proof", ExpectedFactorRevision: 2}
			proved := tx.now.Add(-10 * time.Second)
			tx.stepUpStartResult = iamv1.StepUp{APIVersion: iamv1.APIVersion, Kind: "StepUp", ID: request.StepUpID, RequestID: request.RequestID,
				Operation: iamv1.StepUpReplaceTOTP, ExpectedFactorRevision: 2, State: "PROVED", CreatedAt: tx.now.Add(-30 * time.Second),
				ExpiresAt: tx.now.Add(90 * time.Second), ProvedAt: &proved}
			want := ErrUnavailable
			calls := 1
			switch scenario {
			case "applied", "replay":
				want = nil
			case "wrong-purpose":
				tx.stepUpStartResult.Operation = iamv1.StepUpRegenerateRecoveryCodes
				want, calls = ErrConflict, 0
			case "wrong-request":
				tx.stepUpStartResult.RequestID = "another-command"
				want, calls = ErrConflict, 0
			case "wrong-proof":
				tx.stepUpStartResult.ID = "another-proof"
				want, calls = ErrConflict, 0
			case "unproved":
				tx.stepUpStartResult.State, tx.stepUpStartResult.ProvedAt = "PENDING", nil
				want, calls = ErrConflict, 0
			case "revoked", "generation":
				want, calls = ErrUnauthenticated, 0
			case "first-commit-unknown":
				calls = 0
			case "storage-denied":
				want = ErrForbidden
			}
			if scenario == "replay" || scenario == "consumed-new-factor" {
				tx.stepUpStartResult.State, tx.stepUpStartResult.ConsumedAt = "CONSUMED", &tx.now
			}
			preflight := true
			repository.afterTransaction = func(callbackErr error) error {
				if callbackErr != nil {
					return callbackErr
				}
				if !preflight {
					if scenario == "final-commit-unknown" {
						return ErrUnavailable
					}
					return nil
				}
				preflight = false
				if scenario == "first-commit-unknown" {
					return ErrUnavailable
				}
				for digest, binding := range tx.sessions {
					if binding.Subject.Session.ID == login.Session.ID {
						if scenario == "revoked" {
							binding.Subject.Session.Status = iamv1.SessionRevoked
						}
						if scenario == "generation" {
							binding.CredentialGeneration++
						}
						tx.sessions[digest] = binding
					}
				}
				return nil
			}
			tx.replacementStart = func(mutation TOTPReplacementStart) (TOTPEnrollmentStartResult, error) {
				if mutation.Session.ID != login.Session.ID || mutation.Session.PrincipalID != login.Session.PrincipalID ||
					mutation.Session.AccountID != login.Session.AccountID || mutation.Request != request || mutation.Sealed.FormatVersion != 1 ||
					mutation.FactorID == "" || len(mutation.Sealed.Nonce) != 12 || len(mutation.Sealed.Ciphertext) != 36 {
					t.Fatal("replacement did not carry the exact authenticated intent and sealed factor")
				}
				if scenario == "storage-denied" {
					return TOTPEnrollmentStartResult{}, ErrForbidden
				}
				result := TOTPEnrollmentStartResult{Outcome: "APPLIED", Enrollment: iamv1.TOTPEnrollment{APIVersion: iamv1.APIVersion, Kind: "TOTPEnrollment",
					ID: mutation.FactorID, RequestID: request.RequestID, Purpose: "REPLACEMENT", FactorRevision: 2, State: "PENDING",
					CreatedAt: tx.now, ExpiresAt: tx.stepUpStartResult.ExpiresAt}}
				switch scenario {
				case "replay":
					result.Outcome, result.Enrollment.ID = "EQUAL_REPLAY", "original-factor"
				case "other-factor":
					result.Enrollment.ID = "unrelated-factor"
				case "initial-projection":
					result.Enrollment.Purpose = "INITIAL"
				case "renewed-deadline":
					result.Enrollment.ExpiresAt = tx.now.Add(120 * time.Second)
				case "different-request":
					result.Enrollment.RequestID = "unrelated-request"
				case "different-revision":
					result.Enrollment.FactorRevision++
				}
				return result, nil
			}
			result, err := service.StartTOTPReplacement(t.Context(), login.Credential, request)
			if !errors.Is(err, want) || tx.replacementCalls != calls {
				t.Fatalf("replacement result error=%v calls=%d; want error=%v calls=%d", err, tx.replacementCalls, want, calls)
			}
			if want != nil {
				if result != (iamv1.StartTOTPEnrollmentResponse{}) {
					t.Fatal("failed or unknown transaction returned provisioning")
				}
				return
			}
			if iamv1.ValidateStartTOTPEnrollmentResponse(result) != nil || result.Enrollment.Purpose != "REPLACEMENT" ||
				!result.Enrollment.ExpiresAt.Equal(tx.stepUpStartResult.ExpiresAt) || (result.Provisioning != nil) != (scenario == "applied") {
				t.Fatal("replacement returned the wrong ceremony or replayed secrets")
			}
		})
	}
}

func TestStartStepUpRejectsChangedSettingsIntent(t *testing.T) {
	// The storage port must return the exact non-secret intent, not merely a
	// syntactically valid proof. Real MFA eligibility remains a PostgreSQL gate.
	for _, changed := range []string{"none", "missing", "version", "value", "password", "missing password", "session", "missing session", "operation"} {
		t.Run(changed, func(t *testing.T) {
			tx := newCoreTransaction()
			service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
			if err != nil {
				t.Fatal(err)
			}
			bootstrap := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
				t.Fatal(err)
			}
			login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "settings-proof-login"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password,
				NewPassword: coreSecret(t, "Settings-Proof-Current-Password-92!"), RequestID: "settings-proof-initial-password"}); err != nil {
				t.Fatal(err)
			}
			passwordSettings := authority.DefaultPasswordSettings()
			sessionSettings := iamv1.AccountSessionSettings{IdleTimeoutMinutes: 30}
			networkSettings := iamv1.AccessKeyNetworkRestrictions{AllowedSourceCIDRs: []string{}}
			intent := iamv1.SecuritySettingsUpdateIntent{ExpectedResourceVersion: 1, MFA: iamv1.AccountMFASettings{RequiredForUsers: true}, Password: &passwordSettings, Session: &sessionSettings, AccessKeyNetwork: &networkSettings}
			request := iamv1.StartStepUpRequest{RequestID: "settings-original", Operation: iamv1.StepUpUpdateSecuritySettings, ExpectedFactorRevision: 2, SecuritySettings: &intent}
			returnedIntent := intent
			returnedPassword := passwordSettings
			returnedSession := sessionSettings
			returnedIntent.Password = &returnedPassword
			returnedIntent.Session = &returnedSession
			tx.stepUpStartResult = iamv1.StepUp{APIVersion: iamv1.APIVersion, Kind: "StepUp", ID: "settings-proof", RequestID: request.RequestID,
				Operation: request.Operation, ExpectedFactorRevision: request.ExpectedFactorRevision, SecuritySettings: &returnedIntent,
				State: "PENDING", CreatedAt: tx.now, ExpiresAt: tx.now.Add(120 * time.Second)}
			switch changed {
			case "missing":
				tx.stepUpStartResult.SecuritySettings = nil
			case "version":
				returnedIntent.ExpectedResourceVersion++
			case "value":
				returnedIntent.MFA.RequiredForUsers = false
			case "password":
				returnedPassword.HistoryCount = 24
			case "missing password":
				returnedIntent.Password = nil
			case "session":
				returnedSession.IdleTimeoutMinutes = 60
			case "missing session":
				returnedIntent.Session = nil
			case "operation":
				tx.stepUpStartResult.Operation, tx.stepUpStartResult.SecuritySettings = iamv1.StepUpRegenerateRecoveryCodes, nil
			}
			result, err := service.StartStepUp(t.Context(), login.Credential, request)
			if changed == "none" {
				if err != nil || !reflect.DeepEqual(result.SecuritySettings, &intent) {
					t.Fatal("exact settings proof rejected", err)
				}
			} else if !errors.Is(err, ErrUnavailable) || result != (iamv1.StepUp{}) {
				t.Fatal("changed proof intent escaped authority boundary", err)
			}
		})
	}
}

func TestStepUpStopsAtUnknownAdmissionOrChangedCaller(t *testing.T) {
	// This proves the staged use-case boundary, not SQL durability or MFA
	// eligibility. Real consumption, budget and lock races remain PG18 gates.
	for _, scenario := range []struct {
		name, after, mutation string
		wrongPassword         bool
		denyOTP               bool
		want                  error
		otpReservations       int
		passwordRejections    int
	}{
		{name: "wrong-password", wrongPassword: true, want: ErrUnauthenticated, passwordRejections: 1},
		{name: "password-rejection-unknown", wrongPassword: true, after: "rejection", mutation: "unknown", want: ErrUnavailable, passwordRejections: 1},
		{name: "password-reservation-unknown", after: "password", mutation: "unknown", want: ErrUnavailable},
		{name: "revoked-after-password", after: "password", mutation: "revoke", want: ErrUnauthenticated},
		{name: "generation-changed-after-password", after: "password", mutation: "generation", want: ErrUnauthenticated},
		{name: "otp-reservation-unknown", after: "otp", mutation: "unknown", want: ErrUnavailable, otpReservations: 1},
		{name: "revoked-after-otp", after: "otp", mutation: "revoke", want: ErrUnauthenticated, otpReservations: 1},
		{name: "generation-changed-after-otp", after: "otp", mutation: "generation", want: ErrUnauthenticated, otpReservations: 1},
		{name: "otp-budget-denied", denyOTP: true, want: ErrUnauthenticated, otpReservations: 1, passwordRejections: 1},
		{name: "otp-denial-commit-unknown", denyOTP: true, after: "rejection", mutation: "unknown", want: ErrUnavailable, otpReservations: 1, passwordRejections: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			tx := newCoreTransaction()
			repository := &coreRepository{transaction: tx}
			service, err := newCoreAuthority(repository, Config{})
			if err != nil {
				t.Fatal(err)
			}
			bootstrap := coreBootstrap(t)
			if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
				t.Fatal(err)
			}
			login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "step-up-login"})
			if err != nil {
				t.Fatal(err)
			}
			password := coreSecret(t, "Step-Up-Current-Password-92!")
			if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{
				CurrentPassword: bootstrap.Administrator.Password, NewPassword: password, RequestID: "step-up-initial-change"}); err != nil {
				t.Fatal(err)
			}
			tx.stepUpForVerification = iamv1.StepUp{APIVersion: iamv1.APIVersion, Kind: "StepUp", ID: "original-step-up",
				RequestID: "original-sensitive-command", Operation: "RECOVERY_CODES_REGENERATE", ExpectedFactorRevision: 2,
				State: "PENDING", CreatedAt: tx.now, ExpiresAt: tx.now.Add(120 * time.Second)}
			tx.denyTOTPReservation = scenario.denyOTP
			beforeAttempts, beforeSessions, beforeDecisions := tx.attemptSequence, len(tx.sessions), len(tx.authorizations)
			tx.rejectedAttempts = nil
			injected := false
			repository.afterTransaction = func(callbackErr error) error {
				if callbackErr != nil || injected {
					return callbackErr
				}
				ready := scenario.after == "password" && tx.attemptSequence > beforeAttempts ||
					scenario.after == "otp" && len(tx.totpReservations) > 0 ||
					scenario.after == "rejection" && len(tx.rejectedAttempts) > 0
				if !ready {
					return nil
				}
				injected = true
				if scenario.mutation == "unknown" {
					return ErrUnavailable
				}
				for digest, binding := range tx.sessions {
					if binding.Subject.Session.ID != login.Session.ID {
						continue
					}
					if scenario.mutation == "revoke" {
						binding.Subject.Session.Status = iamv1.SessionRevoked
					} else {
						binding.CredentialGeneration++
					}
					tx.sessions[digest] = binding
				}
				return nil
			}
			if scenario.wrongPassword {
				password = coreSecret(t, "Step-Up-Wrong-Password-38!")
			}
			result, err := service.VerifyStepUp(t.Context(), login.Credential, tx.stepUpForVerification.ID, iamv1.VerifyStepUpRequest{
				RequestID: "original-proof-attempt", Password: password, Code: coreSecret(t, "123456")})
			if !errors.Is(err, scenario.want) || result != (iamv1.StepUp{}) {
				t.Fatal("uncertain or stale proof returned authority", err)
			}
			if scenario.after != "" && !injected {
				t.Fatal("test never reached its actual admission boundary")
			}
			if tx.attemptSequence != beforeAttempts+1 || len(tx.rejectedAttempts) != scenario.passwordRejections ||
				len(tx.totpReservations) != scenario.otpReservations || tx.totpAttemptReads != 0 ||
				len(tx.sessions) != beforeSessions || len(tx.authorizations) != beforeDecisions || tx.stepUpForVerification.State != "PENDING" {
				t.Fatal("failure retried a reservation, read a seed, proved an operation or issued authority")
			}
			for _, attempt := range tx.totpReservations {
				if attempt.AccountID != login.Session.AccountID || attempt.UserID != login.Session.PrincipalID ||
					attempt.SessionID != login.Session.ID || attempt.ReferenceID != tx.stepUpForVerification.ID || attempt.Purpose != "STEP_UP" {
					t.Fatal("OTP reservation lost the original Session or operation")
				}
			}
			// Even exceptional exits must return the bounded expensive-work slot.
			for range 2 {
				if err := service.acquirePasswordWork(t.Context()); err != nil {
					t.Fatal("failed proof leaked password-work capacity", err)
				}
			}
			service.releasePasswordWork()
			service.releasePasswordWork()
		})
	}
}

func TestPasswordRequirementsUseOnlyTheAuthenticatedSelfOrPasswordChallenge(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "requirements-login"})
	if err != nil || !login.MustChangePassword {
		t.Fatal("forced Session fixture", err)
	}
	tx.attachments = map[iamv1.PolicyAttachmentID]iamv1.PolicyAttachment{}
	valid := iamv1.PasswordRequirements{APIVersion: iamv1.APIVersion, Kind: "PasswordRequirements",
		Password: iamv1.AccountPasswordSettings{ExpiryMode: iamv1.PasswordExpiryChange, MinimumLength: 15, HistoryCount: 1}, MaximumLength: 128, MaximumUTF8Bytes: 512, SettingsVersion: 3, Source: "PROTECTED_IDENTITY"}
	tx.passwordRequirements = valid
	got, err := service.PasswordRequirements(t.Context(), login.Credential)
	if err != nil || got != valid || tx.passwordRequirementsSession != login.Session || len(tx.authorizations) != 0 {
		t.Fatal("self observation requires an invented permission or changes identity", err)
	}
	for _, purpose := range []authority.CredentialType{authority.CredentialService, authority.CredentialRoleSession, authority.CredentialAuthenticationChallenge} {
		wrong, err := service.credentials.Issue(purpose, "requirements-wrong-carrier")
		if err != nil {
			t.Fatal(err)
		}
		before := tx.passwordRequirementsReads
		if _, err := service.PasswordRequirements(t.Context(), wrong.Credential); !errors.Is(err, ErrUnauthenticated) || tx.passwordRequirementsReads != before {
			t.Fatal("non-Session reached self rules", err)
		}
	}
	issued, err := service.credentials.Issue(authority.CredentialAuthenticationChallenge, "requirements-challenge")
	if err != nil {
		t.Fatal(err)
	}
	tx.challengeLookupDigest = issued.LookupDigest
	request := iamv1.ChallengePasswordRequirementsRequest{ChallengeCredential: issued.Credential}
	for _, purpose := range []string{"LOGIN", "ENROLLMENT", "RECOVERY"} {
		for _, step := range []string{"TOTP", "ENROLLMENT", "PASSWORD_CHANGE"} {
			tx.challengeCredential = AuthenticationChallengeCredential{AccountID: tx.organization.ID, UserID: tx.principal.ID,
				ID: "requirements-challenge", Purpose: purpose, NextStep: step, VerificationDigest: issued.VerificationDigest}
			before := tx.passwordRequirementsReads
			got, err := service.ChallengePasswordRequirements(t.Context(), "requirements-challenge", request)
			if step == "PASSWORD_CHANGE" && purpose != "RECOVERY" {
				if err != nil || got != valid || tx.passwordRequirementsChallenge != tx.challengeCredential {
					t.Fatal("exact password ceremony rejected", err)
				}
			} else if !errors.Is(err, ErrUnauthenticated) || got != (iamv1.PasswordRequirements{}) || tx.passwordRequirementsReads != before {
				t.Fatal("wrong ceremony reached rules", err)
			}
		}
	}
	tx.challengeCredential.Purpose, tx.challengeCredential.NextStep = "LOGIN", "PASSWORD_CHANGE"
	for _, wrong := range []iamv1.ChallengePasswordRequirementsRequest{{ChallengeCredential: login.Credential}, {ChallengeCredential: coreSecret(t, "unknown-capability")}} {
		before := tx.passwordRequirementsReads
		if _, err := service.ChallengePasswordRequirements(t.Context(), "requirements-challenge", wrong); !errors.Is(err, ErrUnauthenticated) || tx.passwordRequirementsReads != before {
			t.Fatal("wrong credential reached challenge rules", err)
		}
	}
	if _, err := service.ChallengePasswordRequirements(t.Context(), "another-challenge", request); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("path substituted ceremony", err)
	}
	for _, read := range []func() (iamv1.PasswordRequirements, error){
		func() (iamv1.PasswordRequirements, error) {
			return service.PasswordRequirements(t.Context(), login.Credential)
		},
		func() (iamv1.PasswordRequirements, error) {
			return service.ChallengePasswordRequirements(t.Context(), "requirements-challenge", request)
		},
	} {
		for _, failure := range []error{ErrUnauthenticated, ErrUnavailable} {
			tx.passwordRequirements, tx.passwordRequirementsError = valid, failure
			if result, err := read(); !errors.Is(err, failure) || result != (iamv1.PasswordRequirements{}) {
				t.Fatal("failed locked observation escaped", err)
			}
		}
		tx.passwordRequirementsError = nil
		tx.passwordRequirements = valid
		tx.passwordRequirements.Source = "UNKNOWN"
		if result, err := read(); !errors.Is(err, ErrUnavailable) || result != (iamv1.PasswordRequirements{}) {
			t.Fatal("invalid storage projected", err)
		}
	}
	if len(tx.authorizations) != 0 || len(tx.totpReservations) != 0 || len(tx.sessions) != 1 || len(tx.passwordAttempts) != 0 {
		t.Fatalf("read effects: authorizations=%d totpReservations=%d sessions=%d attempts=%d", len(tx.authorizations), len(tx.totpReservations), len(tx.sessions), len(tx.passwordAttempts))
	}
}

func TestPersonalInboxRevalidatesAfterWaitingWithoutTouchingSession(t *testing.T) {
	tx := newCoreTransaction()
	repository := &coreRepository{transaction: tx}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "inbox-login"})
	if err != nil {
		t.Fatal(err)
	}
	count := int64(0)
	watch := InboxRequest{Action: WatchNotifications, Reference: iamv1.EmptyInbox, UnreadCount: &count}
	invalid := []InboxRequest{
		{Action: ReadNotification, Reference: iamv1.EmptyInbox},
		{Action: ReadNotificationsThrough},
		{Action: WatchNotifications, Reference: iamv1.EmptyInbox},
		{Action: CountNotifications, UnreadOnly: true},
		{Action: ListNotifications, Reference: "other/account"},
		{Action: "send"},
	}
	for _, q := range invalid {
		if _, err := service.PersonalInbox(t.Context(), login.Credential, q); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("accepted %s: %v", q.Action, err)
		}
	}
	if _, err := service.PersonalInbox(t.Context(), login.Credential, watch); !errors.Is(err, ErrForbidden) {
		t.Fatal("forced change reached inbox", err)
	}
	caller := login.Session
	user := tx.users[caller.PrincipalID]
	user.MustChangePassword = false
	tx.users[user.ID] = user
	reads := 0
	tx.inbox = func(a iamv1.AccountID, p iamv1.PrincipalID, s iamv1.SessionID, q InboxRequest) iamv1.PersonalNotificationList {
		if a != caller.AccountID || p != caller.PrincipalID || s != caller.ID || q.Action != CountNotifications || !repository.inTransaction {
			t.Fatal("unscoped observation")
		}
		reads++
		return iamv1.PersonalNotificationList{Through: iamv1.EmptyInbox, Items: []iamv1.PersonalNotification{}}
	}
	repository.waitInbox = func(observed InboxObservation) error {
		if repository.inTransaction || observed.Session != caller.ID || observed.Account != caller.AccountID || observed.User != caller.PrincipalID {
			t.Fatal("watch kept a transaction or another identity")
		}
		clear(tx.sessions)
		return nil
	}
	if got, err := service.PersonalInbox(t.Context(), login.Credential, watch); !errors.Is(err, ErrUnauthenticated) || got.Through != "" || reads != 1 || len(tx.sessionTouches) != 0 {
		t.Fatal("revoked watch returned old data or extended the session", err)
	}
}

func TestOwnLoginSessionWorkflowBindsTheActualCallerAndRejectsBadStorage(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{CursorKey: bytes.Repeat([]byte{0x31}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login := func() iamv1.LoginResponse {
		t.Helper()
		result, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "own-login"})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	a, b := login(), login()
	restored, err := service.CurrentSession(t.Context(), a.Credential, true)
	if err != nil || restored.Identity != nil || restored.Session != a.Session || restored.LoginName != "admin" || !restored.MustChangePassword ||
		len(tx.sessions) != 2 || len(tx.sessionTouches) != 0 || len(tx.authorizations) != 0 {
		t.Fatal("browser restoration changed session authority or lost mandatory password change", err)
	}
	t.Run("optional current identity uses exactly the authenticated session", func(t *testing.T) {
		owner := tx.users[a.Session.PrincipalID]
		defer func() { tx.users[a.Session.PrincipalID] = owner }()
		unrestricted := owner
		unrestricted.MustChangePassword = false
		tx.users[a.Session.PrincipalID] = unrestricted
		plain, err := service.CurrentSession(t.Context(), a.Credential, false)
		if err != nil || plain.Identity != nil || plain.MustChangePassword {
			t.Fatal("session-only restoration exposed an identity", err)
		}
		projected, err := service.CurrentSession(t.Context(), a.Credential, true)
		if err != nil || projected.Identity == nil || projected.Session != a.Session {
			t.Fatal("missing initial console identity", err)
		}
		current, err := service.CurrentIdentity(t.Context(), a.Credential)
		if err != nil || !reflect.DeepEqual(*projected.Identity, current) || len(tx.sessionTouches) != 0 || len(tx.authorizations) != 0 {
			t.Fatal("restoration changed identity or extended the session", err)
		}
	})
	// Neither ordinary grants nor clearing forced-change is necessary for this
	// possession-bound reduction. SQL concurrency/history is proved in PG18.
	tx.attachments = map[iamv1.PolicyAttachmentID]iamv1.PolicyAttachment{}
	page, err := service.ListOwnSessions(t.Context(), a.Credential, "")
	if err != nil || iamv1.ValidateSessionList(page) != nil || len(page.Items) != 2 || page.CurrentSessionID != a.Session.ID ||
		page.UserID != a.Session.PrincipalID || !page.ObservedAt.Equal(tx.now) || len(tx.authorizations) != 0 {
		t.Fatal("self directory invented management authority or a caller", err)
	}
	activity, err := service.TouchCurrentSession(t.Context(), a.Credential)
	if err != nil || iamv1.ValidateSessionActivity(activity) != nil || activity.SessionID != a.Session.ID ||
		activity.AccountID != a.Session.AccountID || activity.UserID != a.Session.PrincipalID ||
		!activity.AbsoluteExpiresAt.Equal(a.Session.ExpiresAt) || len(tx.sessionTouches) != 1 || tx.sessionTouches[0] != a.Session ||
		len(tx.authorizations) != 0 {
		t.Fatal("session activity invented management authority or another caller", err)
	}
	if _, err := service.RevokeOwnSession(t.Context(), a.Credential, a.Session.ID, iamv1.RevokeSessionRequest{RequestID: "own-current"}); !errors.Is(err, ErrConflict) || tx.sessionRevocation != nil {
		t.Fatal("current session bypassed logout", err)
	}
	for _, purpose := range []authority.CredentialType{authority.CredentialService, authority.CredentialRoleSession} {
		wrong, err := authority.NewCredentialIssuer(nil).Issue(purpose, "own-other-carrier")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.ListOwnSessions(t.Context(), wrong.Credential, ""); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("non-login directory", err)
		}
		if _, err := service.CurrentSession(t.Context(), wrong.Credential, true); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("restored a non-login credential", err)
		}
		if _, err := service.RevokeOwnSession(t.Context(), wrong.Credential, b.Session.ID, iamv1.RevokeSessionRequest{RequestID: "own-wrong"}); !errors.Is(err, ErrUnauthenticated) || tx.sessionRevocation != nil {
			t.Fatal("non-login revocation", err)
		}
		before := len(tx.sessionTouches)
		if _, err := service.TouchCurrentSession(t.Context(), wrong.Credential); !errors.Is(err, ErrUnauthenticated) || len(tx.sessionTouches) != before {
			t.Fatal("non-login activity touch", err)
		}
	}
	for _, variant := range []string{"null", "cross-account", "cross-user", "duplicate", "expired", "lookahead"} {
		t.Run(variant, func(t *testing.T) {
			items := []iamv1.Session{a.Session}
			switch variant {
			case "null":
				items = nil
			case "cross-account":
				items[0].AccountID = "unrelated-account"
			case "cross-user":
				items[0].PrincipalID = "unrelated-user"
			case "duplicate":
				items = append(items, items[0])
			case "expired":
				items[0].ExpiresAt = tx.now
			case "lookahead":
				items = make([]iamv1.Session, 101)
				for i := range items {
					items[i] = a.Session
					items[i].ID = iamv1.SessionID(fmt.Sprintf("own-%03d", i))
				}
				items[100].PrincipalID = "unrelated-lookahead"
			}
			tx.ownSessionItems = &items
			defer func() { tx.ownSessionItems = nil }()
			if _, err := service.ListOwnSessions(t.Context(), a.Credential, ""); !errors.Is(err, ErrUnavailable) {
				t.Fatal("untrusted storage became a public page", err)
			}
		})
	}
	validActivity := activity
	for name, alter := range map[string]func(*iamv1.SessionActivity){
		"session":  func(value *iamv1.SessionActivity) { value.SessionID = "unrelated-session" },
		"account":  func(value *iamv1.SessionActivity) { value.AccountID = "unrelated-account" },
		"user":     func(value *iamv1.SessionActivity) { value.UserID = "unrelated-user" },
		"idle":     func(value *iamv1.SessionActivity) { value.IdleExpiresAt = value.LastActivityAt.Add(4 * time.Minute) },
		"absolute": func(value *iamv1.SessionActivity) { value.AbsoluteExpiresAt = value.AbsoluteExpiresAt.Add(time.Second) },
		"time":     func(value *iamv1.SessionActivity) { value.LastActivityAt = time.Time{} },
	} {
		t.Run("activity-"+name, func(t *testing.T) {
			candidate := validActivity
			alter(&candidate)
			tx.sessionActivity = &candidate
			defer func() { tx.sessionActivity = nil }()
			if result, err := service.TouchCurrentSession(t.Context(), a.Credential); !errors.Is(err, ErrUnavailable) || result != (iamv1.SessionActivity{}) {
				t.Fatal("untrusted session activity became a public result", err)
			}
		})
	}
	tx.sessionActivityError = ErrConflict
	if result, err := service.TouchCurrentSession(t.Context(), a.Credential); !errors.Is(err, ErrConflict) || result != (iamv1.SessionActivity{}) {
		t.Fatal("failed activity touch escaped", err)
	}
	tx.sessionActivityError = nil
	request := iamv1.RevokeSessionRequest{RequestID: "own-revoke"}
	result, err := service.RevokeOwnSession(t.Context(), a.Credential, b.Session.ID, request)
	if err != nil || result.Outcome != "APPLIED" || result.Revocation.ID != string(b.Session.ID) || tx.sessionRevocation == nil || len(tx.authorizations) != 0 {
		t.Fatal("self reduction required or created a business permit", err)
	}
	mutation := *tx.sessionRevocation
	if mutation.AccountID != a.Session.AccountID || mutation.ActorPrincipalID != a.Session.PrincipalID || mutation.ActorSessionID != a.Session.ID || mutation.SessionID != b.Session.ID ||
		mutation.DecisionID != "" || mutation.AuditEvent.IAMDecisionID != "" || mutation.AuditEvent.Actor.Type != auditv1.ActorUser ||
		mutation.AuditEvent.Actor.ID != auditv1.ActorID(a.Session.PrincipalID) || mutation.AuditEvent.Target.ID != string(b.Session.ID) ||
		mutation.AuditEvent.RequestID != request.RequestID || auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		t.Fatal("self reduction lost actual caller/target or fabricated an audit decision")
	}
	if _, err := service.ListOwnSessions(t.Context(), b.Credential, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("ended caller reached directory", err)
	}
}

func TestOtherSessionWorkflowRequiresActualCallerAndExactCompletion(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "other-login"})
	if err != nil {
		t.Fatal(err)
	}
	tx.attachments = map[iamv1.PolicyAttachmentID]iamv1.PolicyAttachment{}
	request := iamv1.RevokeSessionRequest{RequestID: "other-revoke"}
	valid := iamv1.RevokeOtherSessionsResponse{APIVersion: iamv1.APIVersion, Kind: "OtherSessionsRevocation", Outcome: "APPLIED",
		AccountID: login.Session.AccountID, UserID: login.Session.PrincipalID, CurrentSessionID: login.Session.ID,
		RequestID: request.RequestID, RevokedCount: 0, CompletedAt: tx.now}
	tx.otherSessionResult = valid
	result, err := service.RevokeOtherSessions(t.Context(), login.Credential, request)
	if err != nil || result != valid || tx.otherSessionRevocation == nil || len(tx.authorizations) != 0 {
		t.Fatal("forced-change self reduction invented management authority", err)
	}
	mutation := *tx.otherSessionRevocation
	if mutation.AccountID != valid.AccountID || mutation.UserID != valid.UserID || mutation.ActorSessionID != valid.CurrentSessionID ||
		mutation.AuditEvent.Action != auditv1.ActionIAMOtherSessionsRevoked || mutation.AuditEvent.Target.ID != string(valid.UserID) ||
		mutation.AuditEvent.Actor.ID != auditv1.ActorID(valid.UserID) || mutation.AuditEvent.IAMDecisionID != "" ||
		mutation.AuditEvent.RequestID != request.RequestID || auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		t.Fatal("other session intent lost its actual owner")
	}
	for _, mutate := range []func(*iamv1.RevokeOtherSessionsResponse){
		func(v *iamv1.RevokeOtherSessionsResponse) { v.AccountID = "foreign" },
		func(v *iamv1.RevokeOtherSessionsResponse) { v.UserID = "foreign" },
		func(v *iamv1.RevokeOtherSessionsResponse) { v.CurrentSessionID = "foreign" },
		func(v *iamv1.RevokeOtherSessionsResponse) { v.RequestID = "foreign" },
		func(v *iamv1.RevokeOtherSessionsResponse) { v.CompletedAt = v.CompletedAt.Add(time.Microsecond) },
		func(v *iamv1.RevokeOtherSessionsResponse) { v.CompletedAt = v.CompletedAt.Add(-time.Microsecond) },
		func(v *iamv1.RevokeOtherSessionsResponse) { v.Outcome = "UNKNOWN" },
	} {
		tx.otherSessionResult = valid
		mutate(&tx.otherSessionResult)
		if _, err := service.RevokeOtherSessions(t.Context(), login.Credential, request); !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid storage completion escaped", err)
		}
	}
	tx.otherSessionResult = valid
	tx.otherSessionResult.Outcome = "EQUAL_REPLAY"
	tx.otherSessionResult.CompletedAt = tx.now.Add(-time.Second)
	if _, err := service.RevokeOtherSessions(t.Context(), login.Credential, request); err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []authority.CredentialType{authority.CredentialService, authority.CredentialRoleSession} {
		wrong, err := authority.NewCredentialIssuer(nil).Issue(purpose, "wrong-carrier")
		if err != nil {
			t.Fatal(err)
		}
		tx.otherSessionRevocation = nil
		if _, err := service.RevokeOtherSessions(t.Context(), wrong.Credential, request); !errors.Is(err, ErrUnauthenticated) || tx.otherSessionRevocation != nil {
			t.Fatal("non-login carrier reached reduction", err)
		}
	}
	tx.otherSessionError = ErrConflict
	if _, err := service.RevokeOtherSessions(t.Context(), login.Credential, request); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	tx.otherSessionRevocation = nil
	if _, err := service.RevokeOtherSessions(t.Context(), login.Credential, iamv1.RevokeSessionRequest{}); !errors.Is(err, ErrInvalidArgument) || tx.otherSessionRevocation != nil {
		t.Fatal("bad intent reached storage", err)
	}
}

func TestRoleSelfExitUsesOnlyExactCredentialPossession(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := authority.NewCredentialIssuer(nil).Issue(authority.CredentialRoleSession, "exit-session")
	if err != nil {
		t.Fatal(err)
	}
	// Expired by construction, with no USER/login/PDP context in this adapter.
	// Possession is deliberately not a business authentication substitute.
	session := iamv1.RoleSession{APIVersion: iamv1.APIVersion, Kind: "RoleSession", ID: "exit-session", AccountID: "exit-account",
		RoleID: "exit-role", SourceUserID: "exit-source", Status: iamv1.SessionActive, IssuedAt: tx.now.Add(-2 * time.Hour), ExpiresAt: tx.now.Add(-time.Hour)}
	tx.roleExitCredentials = map[string]RoleSessionExitCredential{issued.LookupDigest: {Session: session, VerificationDigest: issued.VerificationDigest}}
	result, err := service.LogoutRoleSession(t.Context(), issued.Credential, iamv1.LogoutRequest{RequestID: "exit-intent"})
	if err != nil || result.Status != iamv1.SessionRevoked || len(tx.roleExitEvents) != 1 || len(tx.authorizations) != 0 || len(tx.sessions) != 0 {
		t.Fatal("self-exit required current business authority or issued a login", err)
	}
	fact := tx.roleExitEvents[0]
	if auditv1.ValidateEventForSource(auditv1.SourceIAM, fact) != nil || fact.Action != auditv1.ActionIAMRoleSessionExited || fact.IAMDecisionID != "" ||
		fact.Actor.Type != auditv1.ActorRole || fact.Actor.ID != auditv1.ActorID(session.RoleID) || fact.Actor.RoleSession == nil ||
		fact.Actor.RoleSession.SessionID != string(session.ID) || fact.Actor.RoleSession.SourceUserID != auditv1.ActorID(session.SourceUserID) || fact.Target.ID != string(session.ID) {
		t.Fatal("self-exit lost immutable actor/session linkage")
	}
	for _, purpose := range []authority.CredentialType{authority.CredentialSession, authority.CredentialService} {
		other, err := authority.NewCredentialIssuer(nil).Issue(purpose, string(session.ID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.LogoutRoleSession(t.Context(), other.Credential, iamv1.LogoutRequest{RequestID: "exit-wrong-purpose"}); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("non-role credential reached self-exit", err)
		}
	}
	tx.roleExitCredentials[issued.LookupDigest] = RoleSessionExitCredential{Session: session, VerificationDigest: "sha256:" + strings.Repeat("0", 64)}
	if _, err := service.LogoutRoleSession(t.Context(), issued.Credential, iamv1.LogoutRequest{RequestID: "exit-wrong-proof"}); !errors.Is(err, ErrUnauthenticated) || len(tx.roleExitEvents) != 1 {
		t.Fatal("lookup alone proved possession", err)
	}

	serviceIssued, err := authority.NewCredentialIssuer(nil).Issue(authority.CredentialRoleSession, "service-exit-session")
	if err != nil {
		t.Fatal(err)
	}
	serviceSession := iamv1.RoleSession{APIVersion: iamv1.APIVersion, Kind: "RoleSession", ID: "service-exit-session", AccountID: "customer-account",
		RoleID: "service-linked-role", SourceServicePrincipalID: "service-paas", Status: iamv1.SessionActive,
		IssuedAt: tx.now.Add(-2 * time.Minute), ExpiresAt: tx.now.Add(-time.Minute)}
	tx.roleExitCredentials[serviceIssued.LookupDigest] = RoleSessionExitCredential{Session: serviceSession, VerificationDigest: serviceIssued.VerificationDigest}
	serviceResult, err := service.LogoutRoleSession(t.Context(), serviceIssued.Credential, iamv1.LogoutRequest{RequestID: "service-exit-intent"})
	if err != nil || serviceResult.Status != iamv1.SessionRevoked || len(tx.roleExitEvents) != 2 {
		t.Fatal("service role self-exit failed", err)
	}
	serviceFact := tx.roleExitEvents[1]
	if auditv1.ValidateEventForSource(auditv1.SourceIAM, serviceFact) != nil || serviceFact.Actor.RoleSession == nil ||
		serviceFact.Actor.RoleSession.SessionID != string(serviceSession.ID) || serviceFact.Actor.RoleSession.SourceUserID != "" ||
		serviceFact.Actor.RoleSession.SourceServicePrincipalID != auditv1.ActorID(serviceSession.SourceServicePrincipalID) ||
		serviceFact.Target.ID != string(serviceSession.ID) {
		t.Fatal("service role self-exit lost immutable service lineage")
	}
}

func TestAccountSecurityReportUsesCurrentAuthorityAndImmutableSnapshot(t *testing.T) {
	tx := newCoreTransaction()
	sequence := 0
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{NewID: func(prefix string) (string, error) {
		if prefix == "security-report" {
			return "security-report-report", nil
		}
		sequence++
		return fmt.Sprintf("%s-report-%d", prefix, sequence), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "report-login"})
	if err != nil {
		t.Fatal(err)
	}
	currentPassword := coreSecret(t, "Report-Changed-Password-57!")
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password,
		NewPassword: currentPassword, RequestID: "report-password"}); err != nil {
		t.Fatal(err)
	}
	tx.securityReportSnapshot = SecurityReportSnapshot{ObservedAt: tx.now, AccountSecuritySettingsVersion: 1,
		Users: []iamv1.SecurityReportUser{{ID: bootstrap.Administrator.ID, LoginName: bootstrap.Administrator.LoginName,
			DisplayName: bootstrap.Administrator.DisplayName, Status: iamv1.PrincipalActive, Root: true, ResourceVersion: 1,
			CreatedAt: tx.now, MFA: iamv1.SecurityReportMFAState{EnrollmentState: "NEVER_BOUND", FactorRevision: 1},
			LastPasswordLogin: iamv1.SecurityReportTimeObservation{State: iamv1.SecurityReportNotObservedInRetainedIAMState}}},
		AccessKeys: []iamv1.SecurityReportAccessKey{}}
	if _, err := service.CreateAccountSecurityReport(t.Context(), login.Credential, iamv1.CreateAccountSecurityReportRequest{
		RequestID: "report-v1-new", FormatVersion: 1,
	}); !errors.Is(err, ErrConflict) || len(tx.securityReportCreations) != 0 {
		t.Fatal("a new v1 report was created instead of failing closed", err)
	}
	request := iamv1.CreateAccountSecurityReportRequest{RequestID: "report-create", FormatVersion: iamv1.SecurityReportFormatVersion}
	created, err := service.CreateAccountSecurityReport(t.Context(), login.Credential, request)
	if err != nil || created.Outcome != "APPLIED" || created.Metadata.ID != "security-report-report" || len(tx.securityReportCreations) != 1 {
		t.Fatal("create security report", created, err)
	}
	creation := tx.securityReportCreations[0]
	if creation.Session.ID == "" || creation.AccountID != bootstrap.Organization.ID ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, creation.AuditEvent) != nil ||
		creation.AuditEvent.Action != auditv1.ActionIAMSecurityReportCreated || creation.AuditEvent.Target.Kind != auditv1.TargetSecurityReport ||
		creation.AuditEvent.Target.ID != string(created.Metadata.ID) || creation.AuditEvent.IAMDecisionID == "" {
		t.Fatal("security report creation lost its session, decision or audit fact")
	}
	last := tx.authorizations[len(tx.authorizations)-1]
	if !last.Decision.Allowed || last.Decision.Action != iamv1.ActionIAMSecurityReportCreate ||
		last.Decision.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: string(bootstrap.Organization.ID)}) {
		t.Fatal("security report create used the wrong authority")
	}
	replayed, err := service.CreateAccountSecurityReport(t.Context(), login.Credential, request)
	if err != nil || replayed.Outcome != "EQUAL_REPLAY" || replayed.Metadata != created.Metadata || len(tx.securityReportCreations) != 1 {
		t.Fatal("security report exact replay changed the frozen result", replayed, err)
	}
	read, err := service.AccountSecurityReport(t.Context(), login.Credential, created.Metadata.ID, "report-read")
	if err != nil || iamv1.ValidateAccountSecurityReportDetail(read) != nil || read.Report.Metadata != created.Metadata || len(read.Report.Users) != 1 {
		t.Fatal("read security report", err)
	}
	downloaded, err := service.DownloadAccountSecurityReport(t.Context(), login.Credential, created.Metadata.ID, "report-download")
	if err != nil || iamv1.ValidateAccountSecurityReportCSV(created.Metadata, downloaded) != nil || len(tx.securityReportDownloads) != 1 {
		t.Fatal("download security report", err)
	}
	download := tx.securityReportDownloads[0]
	if auditv1.ValidateEventForSource(auditv1.SourceIAM, download.AuditEvent) != nil ||
		download.AuditEvent.Action != auditv1.ActionIAMSecurityReportDownloadStarted || download.AuditEvent.IAMDecisionID == "" {
		t.Fatal("security report download lost its precise fact")
	}
	if _, err := service.AccountSecurityReport(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServicePaaS), created.Metadata.ID, "report-service"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential reached USER security reports", err)
	}
	if _, err := service.Logout(t.Context(), login.Credential, iamv1.LogoutRequest{RequestID: "report-logout"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AccountSecurityReport(t.Context(), login.Credential, created.Metadata.ID, "report-old-session"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("revoked session retained security report access", err)
	}
	tx.now = created.Metadata.ExpiresAt.Add(-30 * time.Minute)
	futureLogin, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: currentPassword, RequestID: "report-expiry-login"})
	if err != nil {
		t.Fatal("create a still-valid Session immediately before report expiry", err)
	}
	tx.now = created.Metadata.ExpiresAt
	if _, err := service.AccountSecurityReport(t.Context(), futureLogin.Credential, created.Metadata.ID, "report-expired-read"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired security report remained readable", err)
	}
	if _, err := service.DownloadAccountSecurityReport(t.Context(), futureLogin.Credential, created.Metadata.ID, "report-expired-download"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired security report remained downloadable", err)
	}
}

func TestAccessAnalyzerUsesCurrentAuthorityAndNeverInventsFindings(t *testing.T) {
	tx := newCoreTransaction()
	sequence := 0
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{CursorKey: bytes.Repeat([]byte{0x5c}, 32), NewID: func(prefix string) (string, error) {
		sequence++
		return fmt.Sprintf("%s-%d", prefix, sequence), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "analyzer-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password,
		NewPassword: coreSecret(t, "Analyzer-Changed-Password-79!"), RequestID: "analyzer-password"}); err != nil {
		t.Fatal(err)
	}
	request := iamv1.CreateAccessAnalyzerRequest{Type: iamv1.AccessAnalyzerUnusedAccess, RequestID: "analyzer-create"}
	created, err := service.CreateAccessAnalyzer(t.Context(), login.Credential, request)
	if err != nil || created.UnusedAccessAgeDays != iamv1.DefaultUnusedAccessAgeDays || created.ResourceVersion != 1 ||
		created.Disposition != (iamv1.AccessDispositionRule{Mode: iamv1.AccessDispositionReviewOnly}) || len(tx.accessAnalyzerCreations) != 1 {
		t.Fatal("create access analyzer", created, err)
	}
	creation := tx.accessAnalyzerCreations[0]
	if creation.Session.ID == "" || creation.AccountID != bootstrap.Organization.ID ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, creation.AuditEvent) != nil ||
		creation.AuditEvent.Action != auditv1.ActionIAMAccessAnalyzerCreated || creation.AuditEvent.Target.Kind != auditv1.TargetAccessAnalyzer ||
		creation.AuditEvent.Target.ID != string(created.ID) || creation.AuditEvent.IAMDecisionID == "" {
		t.Fatal("access analyzer creation lost its session, decision or audit fact")
	}
	replayed, err := service.CreateAccessAnalyzer(t.Context(), login.Credential, request)
	if err != nil || replayed != created || len(tx.accessAnalyzerCreations) != 1 {
		t.Fatal("access analyzer exact replay changed the result", replayed, err)
	}
	listed, err := service.ListAccessAnalyzers(t.Context(), login.Credential, "", "analyzer-list")
	if err != nil || len(listed.Items) != 1 || listed.Items[0] != created {
		t.Fatal("list access analyzers", listed, err)
	}
	read, err := service.AccessAnalyzer(t.Context(), login.Credential, created.ID, "analyzer-read")
	if err != nil || iamv1.ValidateAccessAnalyzerDetail(read) != nil || read.Analyzer != created {
		t.Fatal("read access analyzer", read, err)
	}
	updated, err := service.UpdateAccessAnalyzer(t.Context(), login.Credential, created.ID, iamv1.UpdateAccessAnalyzerRequest{
		Status: iamv1.AccessAnalyzerDisabled, UnusedAccessAgeDays: 60, ResourceVersion: created.ResourceVersion, RequestID: "analyzer-update"})
	if err != nil || updated.Status != iamv1.AccessAnalyzerDisabled || updated.UnusedAccessAgeDays != 60 || updated.ResourceVersion != 2 || len(tx.accessAnalyzerMutations) != 1 {
		t.Fatal("update access analyzer", updated, err)
	}
	mutation := tx.accessAnalyzerMutations[0]
	if auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil ||
		mutation.AuditEvent.Action != auditv1.ActionIAMAccessAnalyzerUpdated || mutation.AuditEvent.Target.ID != string(created.ID) {
		t.Fatal("access analyzer update lost its precise audit fact")
	}
	dispositionRequest := iamv1.SetAccessDispositionRequest{Disposition: iamv1.AccessDispositionRule{
		Mode: iamv1.AccessDispositionDisableAccessKeys, FindingDelayDays: iamv1.DefaultAccessDispositionDelayDays},
		ResourceVersion: updated.ResourceVersion, RequestID: "analyzer-disposition"}
	disposed, err := service.SetAccessDisposition(t.Context(), login.Credential, created.ID, dispositionRequest)
	if err != nil || disposed.Disposition != dispositionRequest.Disposition || disposed.ResourceVersion != 3 || len(tx.accessDispositionMutations) != 1 {
		t.Fatal("set access disposition", disposed, err)
	}
	if mutation := tx.accessDispositionMutations[0]; auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil ||
		mutation.AuditEvent.Action != auditv1.ActionIAMAccessAnalyzerDispositionUpdated || mutation.AuditEvent.Target.ID != string(created.ID) ||
		mutation.AuditEvent.IAMDecisionID == "" {
		t.Fatal("access disposition update lost its precise user decision fact")
	}
	replayedDisposition, err := service.SetAccessDisposition(t.Context(), login.Credential, created.ID, dispositionRequest)
	if err != nil || replayedDisposition != disposed || len(tx.accessDispositionMutations) != 1 {
		t.Fatal("access disposition exact replay changed the result", replayedDisposition, err)
	}
	findings, err := service.ListAccessFindings(t.Context(), login.Credential, created.ID,
		iamv1.AccessFindingFilter{Status: iamv1.AccessFindingStatusAll}, "", "finding-list")
	if err != nil || len(findings.Items) != 0 || len(findings.Coverage) != 6 {
		t.Fatal("list access findings", findings, err)
	}
	for index, coverage := range findings.Coverage {
		if index < 4 {
			if coverage.State != iamv1.AccessObservationInsufficientCoverage || coverage.Reason != iamv1.AccessObservationSourceNotReady ||
				coverage.ObservedFrom == nil || coverage.ObservedThrough == nil {
				t.Fatal("IAM source falsely claimed completed analysis", coverage)
			}
		} else if coverage.State != iamv1.AccessObservationNotIncluded || coverage.Reason != iamv1.AccessObservationSourceNotImplemented {
			t.Fatal("unimplemented product source was not explicit", coverage)
		}
	}
	finding := iamv1.AccessFinding{APIVersion: iamv1.APIVersion, Kind: "AccessFinding", ID: "finding-one",
		AccountID: bootstrap.Organization.ID, AnalyzerID: created.ID, AnalyzerRevision: 1, Type: iamv1.AccessFindingUnusedPassword,
		Status: iamv1.AccessFindingActive, Target: iamv1.ResourceReference{Kind: iamv1.ResourceUser, ID: string(bootstrap.Administrator.ID)},
		TargetResourceVersion: 1, ConditionGeneration: 1, ActivityRevision: 1, WindowStartedAt: tx.now.Add(-90 * 24 * time.Hour),
		ObservedAt: tx.now, ResourceVersion: 1, CreatedAt: tx.now, UpdatedAt: tx.now}
	tx.accessFindings[finding.ID] = finding
	readFinding, err := service.AccessFinding(t.Context(), login.Credential, created.ID, finding.ID, "finding-read")
	if err != nil || iamv1.ValidateAccessFindingDetail(readFinding) != nil || readFinding.Finding != finding {
		t.Fatal("read access finding", readFinding, err)
	}
	archiveRequest := iamv1.AccessFindingDispositionRequest{ResourceVersion: 1, RequestID: "finding-archive"}
	archived, err := service.ArchiveAccessFinding(t.Context(), login.Credential, created.ID, finding.ID, archiveRequest)
	if err != nil || archived.Status != iamv1.AccessFindingArchived || archived.ResourceVersion != 2 || len(tx.accessFindingMutations) != 1 {
		t.Fatal("archive access finding", archived, err)
	}
	if mutation := tx.accessFindingMutations[0]; auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil ||
		mutation.AuditEvent.Action != auditv1.ActionIAMAccessFindingArchived || mutation.AuditEvent.Target.ID != string(finding.ID) {
		t.Fatal("access finding archive lost its exact user decision fact")
	}
	if replayed, replayErr := service.ArchiveAccessFinding(t.Context(), login.Credential, created.ID, finding.ID, archiveRequest); replayErr != nil || replayed != archived || len(tx.accessFindingMutations) != 1 {
		t.Fatal("access finding archive replay changed its completion", replayed, replayErr)
	}
	if _, staleErr := service.UnarchiveAccessFinding(t.Context(), login.Credential, created.ID, finding.ID,
		iamv1.AccessFindingDispositionRequest{ResourceVersion: 1, RequestID: "finding-unarchive-stale"}); !errors.Is(staleErr, ErrConflict) {
		t.Fatal("stale finding disposition was not rejected", staleErr)
	}
	unarchived, err := service.UnarchiveAccessFinding(t.Context(), login.Credential, created.ID, finding.ID,
		iamv1.AccessFindingDispositionRequest{ResourceVersion: 2, RequestID: "finding-unarchive"})
	if err != nil || unarchived.Status != iamv1.AccessFindingActive || unarchived.ResourceVersion != 3 || len(tx.accessFindingMutations) != 2 ||
		tx.accessFindingMutations[1].AuditEvent.Action != auditv1.ActionIAMAccessFindingUnarchived {
		t.Fatal("unarchive access finding", unarchived, err)
	}
	if _, err := service.AccessAnalyzer(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServicePaaS), created.ID, "analyzer-service"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential reached USER access analyzer", err)
	}
}

func TestAccountSecuritySettingsCannotBypassCurrentSessionAndExplicitAuthority(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "settings-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password,
		NewPassword: coreSecret(t, "Settings-Changed-Password-57!"), RequestID: "settings-password"}); err != nil {
		t.Fatal(err)
	}
	if result, err := service.AccountSecuritySettings(t.Context(), login.Credential, "settings-denied"); !errors.Is(err, ErrForbidden) || result.AccountID != "" {
		t.Fatal("root/platform membership substituted for explicit settings authority", err)
	}
	last := tx.authorizations[len(tx.authorizations)-1]
	if last.Decision.Allowed || last.Decision.Action != iamv1.ActionIAMSecuritySettingsRead ||
		last.Decision.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: string(bootstrap.Organization.ID)}) || last.AuditEvent.Action != auditv1.ActionIAMAuthorizationDecided {
		t.Fatal("settings denial did not bind the current real Account and audit decision")
	}
	update := iamv1.UpdateAccountSecuritySettingsRequest{RequestID: "settings-denied-write", StepUpID: "not-a-permit",
		ExpectedResourceVersion: 1, MFA: iamv1.AccountMFASettings{RequiredForUsers: true}, Password: authority.DefaultPasswordSettings(),
		Session: iamv1.AccountSessionSettings{IdleTimeoutMinutes: 30}, AccessKeyNetwork: iamv1.AccessKeyNetworkRestrictions{AllowedSourceCIDRs: []string{}}}
	if _, err := service.UpdateAccountSecuritySettings(t.Context(), login.Credential, update); !errors.Is(err, ErrForbidden) {
		t.Fatal("settings proof ID substituted for current write permission", err)
	}
	last = tx.authorizations[len(tx.authorizations)-1]
	if last.Decision.Allowed || last.Decision.Action != iamv1.ActionIAMSecuritySettingsUpdate ||
		last.Decision.Resource.ID != string(bootstrap.Organization.ID) || tx.settingsMutationCalled {
		t.Fatal("denied settings command reached mutation")
	}
	beforeLockFailure := len(tx.authorizations)
	tx.settingsLockError = ErrUnauthenticated
	if _, err := service.UpdateAccountSecuritySettings(t.Context(), login.Credential, update); !errors.Is(err, ErrUnauthenticated) || len(tx.authorizations) != beforeLockFailure || tx.settingsMutationCalled {
		t.Fatal("locked authentication failure was used to make a new permission decision")
	}
	tx.settingsLockError = nil
	before := len(tx.authorizations)
	tx.profileErr = ErrUnavailable
	if _, err := service.AccountSecuritySettings(t.Context(), login.Credential, "settings-drift"); !errors.Is(err, ErrUnavailable) || len(tx.authorizations) != before {
		t.Fatal("unavailable product authority produced an ordinary settings result")
	}
	tx.profileErr = nil
	if _, err := service.AccountSecuritySettings(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServicePaaS), "settings-service"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential reached settings authority")
	}
	if _, err := service.Logout(t.Context(), login.Credential, iamv1.LogoutRequest{RequestID: "settings-logout"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AccountSecuritySettings(t.Context(), login.Credential, "settings-old-session"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("revoked session reached settings authority")
	}
	if _, err := service.UpdateAccountSecuritySettings(t.Context(), login.Credential, update); !errors.Is(err, ErrUnauthenticated) || tx.settingsMutationCalled {
		t.Fatal("revoked session reached settings mutation")
	}
}

func TestAuthorizationProfileDiscoveryRequiresCurrentAuthorityAndNoPermitCache(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "catalog-login"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListAuthorizationProfiles(t.Context(), login.Credential, "catalog-forced"); !errors.Is(err, ErrForbidden) {
		t.Fatal("temporary forced-change session obtained product metadata")
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{CurrentPassword: bootstrap.Administrator.Password, NewPassword: coreSecret(t, "Catalog-Changed-Password-57!"), RequestID: "catalog-change"}); err != nil {
		t.Fatal(err)
	}
	result, err := service.ListAuthorizationProfiles(t.Context(), login.Credential, "catalog-allowed")
	if err != nil || iamv1.ValidateAuthorizationProfileList(result) != nil || result.AccountID != bootstrap.Organization.ID || len(result.Items) != len(iamv1.AllAuthorizationProfiles()) {
		t.Fatalf("authenticated complete directory failed: %v", err)
	}
	last := tx.authorizations[len(tx.authorizations)-1]
	if last.Decision.Action != iamv1.ActionIAMPolicyList || last.Decision.Resource.Kind != iamv1.ResourceAccount || last.Decision.Resource.ID != string(result.AccountID) || last.Decision.ResourceMode != iamv1.AuthorizationResourceInstance || last.AuditEvent.Action != auditv1.ActionIAMAuthorizationDecided {
		t.Fatal("discovery substituted an installation scope or invented catalog authority")
	}
	result.Items[0].Profile.Actions[0].ResourceKind = "MUTATED"
	fresh, err := service.ListAuthorizationProfiles(t.Context(), login.Credential, "catalog-fresh")
	if err != nil || fresh.Items[0].Profile.Actions[0].ResourceKind == "MUTATED" {
		t.Fatal("caller mutated source profile")
	}
	before := len(tx.authorizations)
	tx.profileErr = ErrUnavailable
	if _, err := service.ListAuthorizationProfiles(t.Context(), login.Credential, "catalog-drift"); !errors.Is(err, ErrUnavailable) || len(tx.authorizations) != before {
		t.Fatal("discovery bypassed registry verification or recorded an ordinary decision for drift")
	}
	tx.profileErr = nil
	if _, err := service.ListAuthorizationProfiles(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServicePaaS), "catalog-service"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential substituted for a user")
	}
	if _, err := service.Logout(t.Context(), login.Credential, iamv1.LogoutRequest{RequestID: "catalog-logout"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListAuthorizationProfiles(t.Context(), login.Credential, "catalog-revoked"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("revoked session reused catalog access")
	}
}

func TestServiceRoleTemplateDiscoveryRequiresDelegatedCurrentAuthority(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{
		LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "template-login",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "bad request"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal("invalid request identity reached template authority")
	}
	if _, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-forced"); !errors.Is(err, ErrForbidden) {
		t.Fatal("temporary forced-change session obtained service template metadata")
	}
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{
		CurrentPassword: bootstrap.Administrator.Password,
		NewPassword:     coreSecret(t, "Template-Changed-Password-58!"),
		RequestID:       "template-change",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-not-delegated"); !errors.Is(err, ErrForbidden) {
		t.Fatal("account administrator silently inherited service-role administration")
	}
	attachment, err := service.CreatePolicyAttachment(t.Context(), login.Credential, iamv1.CreatePolicyAttachmentRequest{
		Target:                iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: string(bootstrap.Administrator.ID)},
		PolicyID:              iamv1.SystemPolicyServiceRoleAdministrator,
		PolicyResourceVersion: 1,
		RequestID:             "template-delegate",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-allowed")
	wanted, wantedErr := authority.BuiltInServiceRoleTemplates()
	if err != nil || wantedErr != nil || iamv1.ValidateServiceRoleTemplateList(result) != nil || !reflect.DeepEqual(result.Items, wanted) {
		t.Fatalf("authenticated service template directory failed: result=%#v err=%v wantedErr=%v", result, err, wantedErr)
	}
	last := tx.authorizations[len(tx.authorizations)-1]
	if last.Decision.Action != iamv1.ActionIAMServiceRoleTemplateList || last.Decision.Resource.Kind != iamv1.ResourceAccount ||
		last.Decision.Resource.ID != string(bootstrap.Organization.ID) || last.Decision.ResourceMode != iamv1.AuthorizationResourceInstance ||
		last.Decision.Subject == nil || last.Decision.Subject.Type != iamv1.SubjectUser || last.AuditEvent.Action != auditv1.ActionIAMAuthorizationDecided {
		t.Fatal("template directory substituted installation authority or lost its user decision")
	}
	result.Items[0].Spec.Workloads[0].ResourceKind = "MUTATED"
	fresh, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-fresh")
	if err != nil || fresh.Items[0].Spec.Workloads[0].ResourceKind == "MUTATED" {
		t.Fatal("caller mutated release-owned service template authority")
	}
	alternate := wanted[0]
	alternate.ID = "managedservice.alternate-reader"
	tx.serviceRoleTemplates = []iamv1.ServiceRoleTemplate{wanted[0], alternate}
	dynamic, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-dynamic")
	if err != nil || len(dynamic.Items) != 2 ||
		!slices.ContainsFunc(dynamic.Items, func(item iamv1.ServiceRoleTemplate) bool { return item.ID == alternate.ID }) {
		t.Fatal("database-backed template directory depended on a code-owned template name")
	}
	tx.serviceRoleTemplates = nil
	before := len(tx.authorizations)
	tx.profileErr = ErrUnavailable
	if _, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-drift"); !errors.Is(err, ErrUnavailable) || len(tx.authorizations) != before {
		t.Fatal("template directory bypassed current profile verification or recorded an ordinary drift decision")
	}
	tx.profileErr = nil
	if _, err := service.ListServiceRoleTemplates(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServicePaaS), "template-service"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential substituted for a current user")
	}
	if _, err := service.RevokePolicyAttachment(t.Context(), login.Credential, attachment.ID, iamv1.RevokePolicyAttachmentRequest{
		ResourceVersion: attachment.ResourceVersion, RequestID: "template-revoke-delegation",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-revoked-delegation"); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked service-role administration remained cached")
	}
	if _, err := service.Logout(t.Context(), login.Credential, iamv1.LogoutRequest{RequestID: "template-logout"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListServiceRoleTemplates(t.Context(), login.Credential, "template-revoked-session"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("revoked session reused service template access")
	}
}

func TestWorkloadRoleBindingRequiresProductAdmissionPassRoleAndDelegatedCurrentAuthority(t *testing.T) {
	tx := newCoreTransaction()
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{CursorKey: bytes.Repeat([]byte{0x73}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	login, err := service.Login(t.Context(), iamv1.LoginRequest{
		LoginName: "admin", Password: bootstrap.Administrator.Password, RequestID: "binding-login",
	})
	if err != nil {
		t.Fatal(err)
	}
	changedPassword := coreSecret(t, "Binding-Changed-Password-62!")
	if _, err := service.ChangePassword(t.Context(), login.Credential, iamv1.ChangePasswordRequest{
		CurrentPassword: bootstrap.Administrator.Password,
		NewPassword:     changedPassword,
		RequestID:       "binding-change",
	}); err != nil {
		t.Fatal(err)
	}
	templates, err := authority.BuiltInServiceRoleTemplates()
	index := slices.IndexFunc(templates, func(item iamv1.ServiceRoleTemplate) bool { return item.Spec.Product == iamv1.ProductManagedService })
	if err != nil || index < 0 {
		t.Fatal("service role template fixture unavailable", err)
	}
	const bindingIdempotencyKey = "binding-create"
	bindingRequestID, err := iamv1.WorkloadRoleCommandRequestID(iamv1.WorkloadRoleCommandBind, bindingIdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := iamv1.NewAuthorizationRequest(iamv1.ActionManagedServiceInstallationRoleBind,
		iamv1.ResourceReference{Kind: iamv1.ResourceServiceInstallation, ID: "service-installation-a"},
		iamv1.AuthorizationResourceInstance, "", bindingRequestID, bindingIdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	request := iamv1.CreateWorkloadRoleBindingRequest{
		IdempotencyKey: bindingIdempotencyKey, Template: templates[index].Reference(), Authorization: authorization,
	}
	paasCredential := coreServiceCredential(t, bootstrap, iamv1.ServicePaaS)
	if _, err := service.CreateWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, request); !errors.Is(err, ErrForbidden) || tx.workloadRoleBindingCreation != nil {
		t.Fatal("account administrator silently inherited service-role consent", err)
	}
	attachment, err := service.CreatePolicyAttachment(t.Context(), login.Credential, iamv1.CreatePolicyAttachmentRequest{
		Target:                iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: string(bootstrap.Administrator.ID)},
		PolicyID:              iamv1.SystemPolicyServiceRoleAdministrator,
		PolicyResourceVersion: 1,
		RequestID:             "binding-delegate",
	})
	if err != nil {
		t.Fatal(err)
	}
	before := len(tx.authorizations)
	result, err := service.CreateWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, request)
	if err != nil || iamv1.ValidateServiceLinkedRoleAccess(result) != nil || len(result.Bindings) != 1 {
		t.Fatal("delegated workload consent failed", err)
	}
	mutation := tx.workloadRoleBindingCreation
	if !tx.workloadRoleBindingSourcesLocked || mutation == nil || mutation.AccountID != bootstrap.Organization.ID || mutation.ActorPrincipalID != bootstrap.Administrator.ID ||
		mutation.ActorSessionID != login.Session.ID || mutation.ServiceLookupDigest == "" || mutation.Template.Reference() != request.Template ||
		mutation.Role.Management != iamv1.RoleServiceLinked || mutation.Role.ID != result.Relation.Role.ID ||
		mutation.Binding.Workload != authorization.Resource || mutation.Binding.ID != result.Bindings[0].ID ||
		mutation.RoleCreationDecisionID == "" || mutation.RolePassDecisionID == "" || mutation.WorkloadDecisionID == "" ||
		mutation.RoleCreatedAuditEvent.Action != auditv1.ActionIAMServiceLinkedRoleCreated ||
		mutation.BindingCreatedAuditEvent.Action != auditv1.ActionIAMWorkloadRoleBindingCreated {
		t.Fatal("consent mutation lost authenticated or immutable authority")
	}
	if len(tx.authorizations) != before+3 {
		t.Fatal("consent did not record exactly product, create and pass decisions")
	}
	wantDecisions := map[iamv1.Action]iamv1.DecisionID{
		iamv1.ActionManagedServiceInstallationRoleBind: mutation.WorkloadDecisionID,
		iamv1.ActionIAMServiceLinkedRoleCreate:         mutation.RoleCreationDecisionID,
		iamv1.ActionIAMRolePass:                        mutation.RolePassDecisionID,
	}
	seen := make(map[iamv1.Action]bool, len(wantDecisions))
	for _, authorization := range tx.authorizations[before:] {
		decision := authorization.Decision
		wantID, known := wantDecisions[decision.Action]
		if !known || seen[decision.Action] || decision.ID != wantID || !decision.Allowed ||
			decision.Subject == nil || decision.Subject.Type != iamv1.SubjectUser ||
			decision.Subject.ID != string(bootstrap.Administrator.ID) {
			t.Fatal("consent decision chain changed", decision)
		}
		seen[decision.Action] = true
	}
	if len(seen) != len(wantDecisions) {
		t.Fatal("consent decision chain omitted required actions")
	}
	tx.workloadRoleCommandResults = iamv1.WorkloadRoleCommandResultList{
		APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleCommandResultList",
		Items: []iamv1.WorkloadRoleCommandResult{{
			APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleCommandResult",
			CommandType: iamv1.WorkloadRoleCommandBind, IdempotencyKey: mutation.Request.IdempotencyKey,
			RequestDigest: mutation.RequestDigest, Workload: mutation.Binding.Workload,
			BindingID: mutation.Binding.ID, CompletedAt: mutation.Binding.CreatedAt,
		}},
	}
	freshLogin, err := service.Login(t.Context(), iamv1.LoginRequest{
		LoginName: "admin", Password: changedPassword, RequestID: "binding-result-fresh-login",
	})
	if err != nil {
		t.Fatal(err)
	}
	commandResults, err := service.ListWorkloadRoleCommandResults(
		t.Context(), paasCredential, freshLogin.Credential, iamv1.WorkloadRoleCommandBind,
	)
	if err != nil || !reflect.DeepEqual(commandResults, tx.workloadRoleCommandResults) ||
		tx.workloadRoleCommandRead == nil ||
		tx.workloadRoleCommandRead.AccountID != bootstrap.Organization.ID ||
		tx.workloadRoleCommandRead.ActorPrincipalID != bootstrap.Administrator.ID ||
		tx.workloadRoleCommandRead.ServiceLookupDigest == "" ||
		tx.workloadRoleCommandRead.ServiceIdentity.Purpose != iamv1.ServicePaaS ||
		tx.workloadRoleCommandRead.CommandType != iamv1.WorkloadRoleCommandBind ||
		tx.workloadRoleCommandRead.RetentionSeconds != 7*24*60*60 {
		t.Fatal("workload Role command result lookup lost current credential authority", err)
	}
	if _, err := service.ListWorkloadRoleCommandResults(t.Context(),
		coreServiceCredential(t, bootstrap, iamv1.ServiceAudit), freshLogin.Credential,
		iamv1.WorkloadRoleCommandBind); !errors.Is(err, ErrForbidden) {
		t.Fatal("non-PaaS service read workload Role command history", err)
	}
	if _, err := service.ListWorkloadRoleCommandResults(t.Context(), paasCredential, paasCredential,
		iamv1.WorkloadRoleCommandBind); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential substituted for current USER command-result authority", err)
	}
	validCommandResults := tx.workloadRoleCommandResults
	validCommandResults.Items = append([]iamv1.WorkloadRoleCommandResult(nil), tx.workloadRoleCommandResults.Items...)
	tx.workloadRoleCommandResults.Items[0].CommandType = iamv1.WorkloadRoleCommandUnbind
	if _, err := service.ListWorkloadRoleCommandResults(t.Context(), paasCredential, freshLogin.Credential,
		iamv1.WorkloadRoleCommandBind); !errors.Is(err, ErrUnavailable) {
		t.Fatal("mismatched workload Role command result escaped fail-closed validation", err)
	}
	tx.workloadRoleCommandResults = validCommandResults
	assumeRequest := iamv1.AssumeServiceRoleRequest{BindingID: mutation.Binding.ID, RequestID: "service-role-assume"}
	assumed, err := service.AssumeServiceRole(t.Context(), paasCredential, assumeRequest)
	if err != nil || iamv1.ValidateAssumeRoleResponse(assumed) != nil || assumed.Outcome != "APPLIED" ||
		assumed.Session.AccountID != bootstrap.Organization.ID || assumed.Session.RoleID != mutation.Role.ID ||
		assumed.Session.SourceServicePrincipalID != "service-paas" || assumed.Session.SourceUserID != "" ||
		!assumed.Credential.Present() || !assumed.Session.ExpiresAt.Equal(tx.now.Add(15*time.Minute)) {
		t.Fatal("service role session did not derive its current binding authority", err)
	}
	issuance := tx.serviceRoleSessionIssuance
	if issuance == nil || issuance.BindingID != mutation.Binding.ID || issuance.Identity.PrincipalID != "service-paas" ||
		issuance.ExpectedBindingVersion != mutation.Binding.ResourceVersion || issuance.ExpectedSecurityGeneration != 1 ||
		issuance.DurationSeconds != 15*60 || issuance.AuditEvent.Action != auditv1.ActionIAMServiceRoleSessionIssued ||
		issuance.AuditEvent.Actor != (auditv1.ActorReference{Type: auditv1.ActorServiceAccount, ID: "service-paas"}) ||
		issuance.AuditEvent.IAMDecisionID != "" || issuance.AuditEvent.Target.ID != string(assumed.Session.ID) {
		t.Fatal("service role issuance lost current binding or service lineage")
	}
	replayed, err := service.AssumeServiceRole(t.Context(), paasCredential, assumeRequest)
	if err != nil || replayed.Outcome != "EQUAL_REPLAY" || replayed.Credential.Present() || replayed.Session != assumed.Session {
		t.Fatal("service role issuance replayed a credential or changed identity", err)
	}
	read, found, err := service.GetServiceRoleSessionByRequest(t.Context(), paasCredential, assumeRequest.RequestID)
	if err != nil || !found || read != assumed.Session {
		t.Fatal("service role completion lookup lost its non-secret receipt", err)
	}
	tooLong := uint32(15*60 + 1)
	if _, err := service.AssumeServiceRole(t.Context(), paasCredential, iamv1.AssumeServiceRoleRequest{
		BindingID: mutation.Binding.ID, DurationSeconds: &tooLong, RequestID: "service-role-too-long",
	}); !errors.Is(err, ErrForbidden) {
		t.Fatal("service role template duration ceiling was not enforced", err)
	}
	if _, err := service.AssumeServiceRole(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServiceAudit),
		iamv1.AssumeServiceRoleRequest{BindingID: mutation.Binding.ID, RequestID: "service-role-wrong-service"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("another service principal assumed the binding", err)
	}
	changed := assumeRequest
	shorter := uint32(iamv1.MinRoleSessionDurationSeconds)
	changed.DurationSeconds = &shorter
	if _, err := service.AssumeServiceRole(t.Context(), paasCredential, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("service role request identity accepted a changed intent", err)
	}
	directory, err := service.ListServiceLinkedRoles(t.Context(), login.Credential, "", "binding-directory")
	if err != nil || iamv1.ValidateServiceLinkedRoleList(directory) != nil || len(directory.Items) != 1 ||
		directory.AccountID != bootstrap.Organization.ID || directory.Items[0].Relation.Role.ID != mutation.Role.ID ||
		directory.Items[0].BindingCount != 1 || directory.Items[0].ActiveBindingCount != 1 {
		t.Fatal("current Account service-linked role directory is incomplete", err)
	}
	detail, err := service.GetServiceLinkedRole(t.Context(), login.Credential, mutation.Role.ID, "", "binding-detail")
	if err != nil || iamv1.ValidateServiceLinkedRoleAccess(detail) != nil ||
		detail.Relation.Role.ID != mutation.Role.ID || len(detail.Bindings) != 1 || detail.Bindings[0].ID != mutation.Binding.ID {
		t.Fatal("service-linked role detail lost binding history", err)
	}
	if tx.serviceLinkedRoleListRead == nil || tx.serviceLinkedRoleRead == nil ||
		tx.serviceLinkedRoleListRead.AccountID != bootstrap.Organization.ID ||
		tx.serviceLinkedRoleRead.RoleID != mutation.Role.ID {
		t.Fatal("service-linked role read accepted a caller-selected Account or lost the exact Role")
	}
	if _, err := service.ListServiceLinkedRoles(t.Context(), paasCredential, "", "binding-directory-service"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("service credential substituted for a current USER directory session", err)
	}
	const revokeIdempotencyKey = "binding-revoke"
	revokeRequestID, err := iamv1.WorkloadRoleCommandRequestID(iamv1.WorkloadRoleCommandUnbind, revokeIdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	revokeAuthorization, err := iamv1.NewAuthorizationRequest(iamv1.ActionManagedServiceInstallationRoleUnbind,
		mutation.Binding.Workload, iamv1.AuthorizationResourceInstance, "", revokeRequestID, revokeIdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	revokeRequest := iamv1.RevokeWorkloadRoleBindingRequest{
		IdempotencyKey: revokeIdempotencyKey, Authorization: revokeAuthorization, ResourceVersion: 1,
	}
	before = len(tx.authorizations)
	revoked, err := service.RevokeWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, mutation.Binding.ID, revokeRequest)
	if err != nil || iamv1.ValidateWorkloadRoleBinding(revoked) != nil || revoked.ID != mutation.Binding.ID ||
		revoked.Status != iamv1.WorkloadRoleBindingRevoked || revoked.ResourceVersion != 2 || revoked.RevokedAt == nil {
		t.Fatal("delegated workload revocation failed", err)
	}
	revocation := tx.workloadRoleBindingRevocation
	if revocation == nil || revocation.AccountID != bootstrap.Organization.ID || revocation.BindingID != mutation.Binding.ID ||
		revocation.ActorPrincipalID != bootstrap.Administrator.ID || revocation.ActorSessionID != login.Session.ID ||
		revocation.ServiceLookupDigest == "" || revocation.ServicePurpose != iamv1.ServicePaaS ||
		!reflect.DeepEqual(revocation.Request, revokeRequest) || revocation.WorkloadDecisionID == "" ||
		revocation.BindingRevokeDecisionID == "" || revocation.RolePassDecisionID == "" ||
		revocation.AuditEvent.Action != auditv1.ActionIAMWorkloadRoleBindingRevoked ||
		revocation.AuditEvent.IAMDecisionID != auditv1.DecisionID(revocation.BindingRevokeDecisionID) {
		t.Fatal("revocation mutation lost authenticated or immutable authority")
	}
	if len(tx.authorizations) != before+3 {
		t.Fatal("revocation did not record exactly product, revoke and pass decisions")
	}
	wantDecisions = map[iamv1.Action]iamv1.DecisionID{
		iamv1.ActionManagedServiceInstallationRoleUnbind: revocation.WorkloadDecisionID,
		iamv1.ActionIAMWorkloadRoleBindingRevoke:         revocation.BindingRevokeDecisionID,
		iamv1.ActionIAMRolePass:                          revocation.RolePassDecisionID,
	}
	seen = make(map[iamv1.Action]bool, len(wantDecisions))
	for _, authorization := range tx.authorizations[before:] {
		decision := authorization.Decision
		wantID, known := wantDecisions[decision.Action]
		if !known || seen[decision.Action] || decision.ID != wantID || !decision.Allowed ||
			decision.Subject == nil || decision.Subject.Type != iamv1.SubjectUser ||
			decision.Subject.ID != string(bootstrap.Administrator.ID) {
			t.Fatal("revocation decision chain changed", decision)
		}
		seen[decision.Action] = true
	}
	if len(seen) != len(wantDecisions) {
		t.Fatal("revocation decision chain omitted required actions")
	}
	if replayed, err := service.RevokeWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, mutation.Binding.ID, revokeRequest); err != nil ||
		replayed.ID != revoked.ID || replayed.ResourceVersion != revoked.ResourceVersion || replayed.RevokedAt == nil || !replayed.RevokedAt.Equal(*revoked.RevokedAt) {
		t.Fatal("equal workload revocation replay changed its terminal result", err)
	}
	if _, err := service.AssumeServiceRole(t.Context(), paasCredential, iamv1.AssumeServiceRoleRequest{
		BindingID: mutation.Binding.ID, RequestID: "service-role-after-revoke",
	}); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked workload binding could still issue a service role session", err)
	}
	invalid := request
	invalid.Authorization, err = iamv1.NewAuthorizationRequest(iamv1.ActionManagedServiceInstallationRead,
		authorization.Resource, iamv1.AuthorizationResourceInstance, "", "binding-read", "binding-read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, invalid); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal("non-bind product action entered consent", err)
	}
	if _, err := service.CreateWorkloadRoleBinding(t.Context(), coreServiceCredential(t, bootstrap, iamv1.ServiceAudit), login.Credential, request); !errors.Is(err, ErrForbidden) {
		t.Fatal("another service purpose entered consent", err)
	}
	if _, err := service.RevokePolicyAttachment(t.Context(), login.Credential, attachment.ID, iamv1.RevokePolicyAttachmentRequest{
		ResourceVersion: attachment.ResourceVersion, RequestID: "binding-revoke-delegation",
	}); err != nil {
		t.Fatal(err)
	}
	tx.workloadRoleBindingCreation = nil
	tx.workloadRoleBindingRevocation = nil
	retiredTemplate := templates[index]
	retiredTemplate.Status = iamv1.ServiceRoleTemplateRetired
	tx.serviceRoleTemplates = []iamv1.ServiceRoleTemplate{retiredTemplate}
	if _, err := service.CreateWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, request); !errors.Is(err, ErrForbidden) || tx.workloadRoleBindingCreation != nil {
		t.Fatal("retired template disclosed state before revoked service-role administration was enforced", err)
	}
	if _, err := service.ListServiceLinkedRoles(t.Context(), login.Credential, "", "binding-directory-revoked"); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked service-role administration retained directory access", err)
	}
	if _, err := service.GetServiceLinkedRole(t.Context(), login.Credential, mutation.Role.ID, "", "binding-detail-revoked"); !errors.Is(err, ErrForbidden) {
		t.Fatal("revoked service-role administration retained detail access", err)
	}
	if _, err := service.RevokeWorkloadRoleBinding(t.Context(), paasCredential, login.Credential, mutation.Binding.ID, revokeRequest); !errors.Is(err, ErrForbidden) || tx.workloadRoleBindingRevocation != nil {
		t.Fatal("revoked service-role administration retained unbind authority", err)
	}
}

func TestTransactionRetryYieldsToContendingCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, err := newCoreAuthority(&coreRepository{transaction: newCoreTransaction()}, Config{})
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		// A concurrent commit is not yet visible. Each whole-transaction retry
		// must obtain a fresh observation, eventually discovering the conflict.
		attempts := 0
		err = service.withinTransaction(t.Context(), func(context.Context, Transaction) error {
			attempts++
			if time.Since(started) < 120*time.Millisecond {
				return fmt.Errorf("serialization: %w", ErrRetryableTransaction)
			}
			return ErrConflict
		})
		if !errors.Is(err, ErrConflict) || attempts > defaultMaxTransactionAttempts {
			t.Fatalf("contending commit was not reobserved within budget: attempts=%d err=%v", attempts, err)
		}
		if elapsed := time.Since(started); elapsed < 120*time.Millisecond || elapsed > 550*time.Millisecond {
			t.Fatalf("retry wait outside bounded contention budget: %s", elapsed)
		}
	})
}

func TestTransactionRetryCancellationAndTerminalResults(t *testing.T) {
	for _, terminal := range []error{nil, ErrConflict, ErrForbidden, ErrUnavailable} {
		t.Run(fmt.Sprint(terminal), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, err := newCoreAuthority(&coreRepository{transaction: newCoreTransaction()}, Config{})
				if err != nil {
					t.Fatal(err)
				}
				started, attempts := time.Now(), 0
				err = service.withinTransaction(t.Context(), func(context.Context, Transaction) error { attempts++; return terminal })
				if !errors.Is(err, terminal) || attempts != 1 || time.Since(started) != 0 {
					t.Fatalf("terminal result retried or delayed: attempts=%d err=%v", attempts, err)
				}
			})
		})
	}
	t.Run("cancel during backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			service, err := newCoreAuthority(&coreRepository{transaction: newCoreTransaction()}, Config{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			defer cancel()
			started, attempts := time.Now(), 0
			err = service.withinTransaction(ctx, func(context.Context, Transaction) error { attempts++; return ErrRetryableTransaction })
			if !errors.Is(err, context.DeadlineExceeded) || attempts != 1 || time.Since(started) != time.Millisecond {
				t.Fatalf("cancellation failed to bound retry: attempts=%d err=%v", attempts, err)
			}
		})
	})
	for _, limit := range []int{1, defaultMaxTransactionAttempts, 10} {
		t.Run(fmt.Sprintf("exhaustion-%d", limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, err := newCoreAuthority(&coreRepository{transaction: newCoreTransaction()}, Config{MaxTransactionAttempts: limit})
				if err != nil {
					t.Fatal(err)
				}
				started, attempts := time.Now(), 0
				err = service.withinTransaction(t.Context(), func(context.Context, Transaction) error { attempts++; return ErrRetryableTransaction })
				if !errors.Is(err, ErrRetryableTransaction) || errors.Is(err, ErrConflict) || attempts != limit {
					t.Fatalf("exhaustion substituted a business outcome: attempts=%d err=%v", attempts, err)
				}
				elapsed := time.Since(started)
				if limit == 1 && elapsed != 0 || elapsed > time.Duration(limit-1)*200*time.Millisecond {
					t.Fatalf("exhausted transaction waited beyond budget: %s", elapsed)
				}
			})
		})
	}
}

func TestLocalRecoveryWorkflowBindsOnePrivateIntentToOneSanitizedFact(t *testing.T) {
	secret := func(value string) iamv1.Secret {
		result, err := iamv1.NewSecret(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	local := iamv1.LocalCredentialRecoveryAuthority{APIVersion: iamv1.APIVersion, Kind: "LocalCredentialRecoveryAuthority", Purpose: iamv1.LocalCredentialRecoveryPurpose,
		Scope:         iamv1.LocalCredentialRecoveryScope{InstallationID: "installation-local", BootstrapDigest: "sha256:" + strings.Repeat("b", 64), AccountID: "organization-local", PrincipalID: "principal-original"},
		CapabilityKey: secret(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x47}, 32)))}
	request, err := iamv1.SignLocalCredentialRecoveryRequest(local, iamv1.LocalCredentialRecoveryRequest{APIVersion: iamv1.APIVersion, Kind: "LocalCredentialRecoveryRequest", Purpose: iamv1.LocalCredentialRecoveryPurpose,
		Scope: local.Scope, CommandID: "command-local", Expected: iamv1.LocalCredentialRecoveryExpected{OrganizationResourceVersion: 1, PrincipalResourceVersion: 2, CredentialGeneration: 3, PlatformBindingID: "binding-original", PlatformBindingResourceVersion: 4},
		NewPassword: secret("Unit-Local-Private-Password-67!")})
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := iamv1.VerifyLocalCredentialRecoveryRequest(local, request)
	if err != nil {
		t.Fatal(err)
	}
	repository := &coreRepository{transaction: newCoreTransaction()}
	transaction := repository.transaction
	currentPassword, err := authority.NewPasswordHasher(nil).Hash(secret("Current-Local-Password-77!"))
	if err != nil {
		t.Fatal(err)
	}
	transaction.localRecoveryMaterial = PasswordReplacementMaterial{PasswordHash: currentPassword, CredentialGeneration: 3,
		PasswordHistory: []authority.PasswordHash{}, HistoryDigest: "sha256:" + strings.Repeat("c", 64)}
	completed := iamv1.LocalCredentialRecoveryResult{APIVersion: iamv1.APIVersion, Kind: "LocalCredentialRecoveryResult", State: "APPLIED", Scope: local.Scope,
		CommandID: request.CommandID, InputCommitment: commitment, PreviousCredentialGeneration: 3, CredentialGeneration: 4, PrincipalResourceVersion: 3,
		RevokedSessions: 2, AuditEventID: "event-local", CompletedAt: transaction.now}
	transaction.localRecoveryResult = completed
	service, err := newCoreAuthority(repository, Config{NewID: func(string) (string, error) { return "event-local", nil }})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.RecoverLocalCredentials(context.Background(), local, request)
	if err != nil || result != completed || transaction.localRecoveryMutation == nil {
		t.Fatalf("local workflow rejected its exact result: %v", err)
	}
	mutation := *transaction.localRecoveryMutation
	if mutation.Scope != local.Scope || mutation.Expected != request.Expected || mutation.InputCommitment != commitment || mutation.CommandID != request.CommandID ||
		mutation.ExpectedPassword.PasswordHash != currentPassword || mutation.ExpectedPassword.CredentialGeneration != 3 ||
		mutation.ExpectedPassword.HistoryDigest != transaction.localRecoveryMaterial.HistoryDigest {
		t.Fatal("local mutation substituted its authority or expected intent")
	}
	if matched, err := authority.NewPasswordHasher(nil).Verify(request.NewPassword, mutation.PasswordHash); err != nil || !matched {
		t.Fatal("local workflow did not use the established password hash profile")
	}
	event := mutation.AuditEvent
	if auditv1.ValidateEventForSource(auditv1.SourceIAM, event) != nil || event.Action != auditv1.ActionIAMInstallationPrimaryCredentialsRecovered ||
		event.Actor != (auditv1.ActorReference{Type: auditv1.ActorSystem, ID: iamv1.LocalCredentialRecoveryActor}) || event.InstallationID != local.Scope.InstallationID || event.TenantID != "" ||
		event.Target.ID != string(local.Scope.PrincipalID) || event.Target.TenantID != auditv1.TenantID(local.Scope.AccountID) || event.RequestID != request.CommandID || event.CorrelationID != request.CommandID || event.OccurredAt != transaction.now || event.IAMDecisionID != "" {
		t.Fatal("local workflow broadened or fabricated security authority")
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{string(request.NewPassword.CopyBytes()), string(request.Capability.CopyBytes()), string(local.CapabilityKey.CopyBytes()), string(mutation.PasswordHash)} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("local security fact contains private recovery material")
		}
	}
	transaction.localRecoveryMutation = nil
	forged := request
	forged.Expected.CredentialGeneration++
	if _, err := service.RecoverLocalCredentials(context.Background(), local, forged); !errors.Is(err, ErrForbidden) || transaction.localRecoveryMutation != nil {
		t.Fatal("unproved recovery intent reached the transaction")
	}
	transaction.localRecoveryResult.Scope.PrincipalID = "principal-substituted"
	if _, err := service.RecoverLocalCredentials(context.Background(), local, request); !errors.Is(err, ErrUnavailable) {
		t.Fatal("workflow accepted a substituted completion")
	}
	transaction.localRecoveryInspection = iamv1.LocalCredentialRecoveryInspection{APIVersion: iamv1.APIVersion, Kind: "LocalCredentialRecoveryInspection", Scope: local.Scope, State: "ELIGIBLE", Expected: &request.Expected}
	if _, err := service.InspectLocalCredentialRecovery(context.Background(), local, nil); err != nil {
		t.Fatal(err)
	}
	transaction.localRecoveryInspection.Scope.AccountID = "organization-substituted"
	if _, err := service.InspectLocalCredentialRecovery(context.Background(), local, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatal("inspection returned another tenant's authority")
	}
	t.Run("new input admission uses prepared history outside transaction", func(t *testing.T) {
		transaction.localRecoveryInspection = iamv1.LocalCredentialRecoveryInspection{}
		transaction.localRecoveryMutation = nil
		transaction.localRecoveryResult = completed
		entropy := &passwordEntropyProbe{testing: t, repository: repository}
		service.passwords = authority.NewPasswordHasher(entropy)
		recent := secret("Recent-Local-Password-78!")
		hash, err := authority.NewPasswordHasher(nil).Hash(recent)
		if err != nil {
			t.Fatal(err)
		}
		transaction.localRecoveryMaterial.PasswordHistory = []authority.PasswordHash{hash}
		for _, password := range []iamv1.Secret{secret("Current-Local-Password-77!"), recent} {
			reused := request
			reused.NewPassword = password
			reused, err = iamv1.SignLocalCredentialRecoveryRequest(local, reused)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.RecoverLocalCredentials(t.Context(), local, reused); !errors.Is(err, ErrInvalidArgument) || transaction.localRecoveryMutation != nil {
				t.Fatal("new recovery admitted current/recent password", err)
			}
		}
		if _, err := service.RecoverLocalCredentials(t.Context(), local, request); err != nil {
			t.Fatal("fresh local recovery rejected", err)
		}
	})
	t.Run("unknown preparation commit cannot reach hashing or final write", func(t *testing.T) {
		transaction.localRecoveryInspection = iamv1.LocalCredentialRecoveryInspection{}
		transaction.localRecoveryMutation = nil
		var entropy bytes.Buffer
		service.passwords = authority.NewPasswordHasher(io.TeeReader(passwordEntropyProbe{t, repository}, &entropy))
		prepared := false
		transaction.onLocalRecoveryPrepare = func() { prepared = true }
		repository.afterTransaction = func(err error) error {
			if prepared {
				return ErrUnavailable
			}
			return err
		}
		defer func() { transaction.onLocalRecoveryPrepare = nil; repository.afterTransaction = nil }()
		if _, err := service.RecoverLocalCredentials(t.Context(), local, request); !errors.Is(err, ErrUnavailable) || !prepared || entropy.Len() != 0 || transaction.localRecoveryMutation != nil {
			t.Fatal("uncertain preparation reached recovery write", err)
		}
	})
	t.Run("historical input is not a new password write", func(t *testing.T) {
		old := request
		old.CommandID, old.NewPassword = "historical-local", secret("Old-Secret-49!")
		old, err = iamv1.SignLocalCredentialRecoveryRequest(local, old)
		if err != nil {
			t.Fatal(err)
		}
		oldCommitment, err := iamv1.VerifyLocalCredentialRecoveryRequest(local, old)
		if err != nil {
			t.Fatal(err)
		}
		historical := completed
		historical.CommandID, historical.InputCommitment = old.CommandID, oldCommitment
		transaction.localRecoveryInspection = iamv1.LocalCredentialRecoveryInspection{APIVersion: iamv1.APIVersion,
			Kind: "LocalCredentialRecoveryInspection", Scope: local.Scope, State: "COMPLETED", CommandID: old.CommandID,
			InputCommitment: oldCommitment, Expected: &old.Expected, Result: &historical}
		transaction.localRecoveryMutation = nil
		service.passwords = authority.NewPasswordHasher(bytes.NewReader(nil))
		for range cap(service.passwordWork) {
			if err := service.acquirePasswordWork(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		replayed, err := service.RecoverLocalCredentials(t.Context(), local, old)
		for range cap(service.passwordWork) {
			service.releasePasswordWork()
		}
		want := historical
		want.State = "EQUAL_REPLAY"
		if err != nil || replayed != want || transaction.localRecoveryMutation != nil {
			t.Fatal("historical completion rehashed or rewrote the password", err)
		}
		changed := old
		changed.Expected.CredentialGeneration++
		changed, err = iamv1.SignLocalCredentialRecoveryRequest(local, changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.RecoverLocalCredentials(t.Context(), local, changed); err == nil || transaction.localRecoveryMutation != nil {
			t.Fatal("replay accepted altered expected authority")
		}
		transaction.localRecoveryInspection = iamv1.LocalCredentialRecoveryInspection{}
		transaction.onLocalRecoveryPrepare = func() {
			transaction.localRecoveryPrepared = iamv1.LocalCredentialRecoveryInspection{APIVersion: iamv1.APIVersion,
				Kind: "LocalCredentialRecoveryInspection", Scope: local.Scope, State: "COMPLETED", CommandID: old.CommandID,
				InputCommitment: oldCommitment, Expected: &old.Expected, Result: &historical}
		}
		replayed, err = service.RecoverLocalCredentials(t.Context(), local, old)
		if err != nil || replayed != want || transaction.localRecoveryMutation != nil {
			t.Fatal("completion between inspection and preparation rehashed or rejected historical intent", err)
		}
		transaction.onLocalRecoveryPrepare = nil
		transaction.localRecoveryPrepared = iamv1.LocalCredentialRecoveryInspection{}
		if _, err := service.RecoverLocalCredentials(t.Context(), local, old); !errors.Is(err, ErrInvalidArgument) || transaction.localRecoveryMutation != nil {
			t.Fatal("NOT_FOUND admitted a new weak password", err)
		}
	})
}

func TestAuditProofClosedHistoricalMappings(t *testing.T) {
	for _, mapping := range []struct {
		event    auditv1.Action
		action   iamv1.Action
		resource string
	}{
		{auditv1.ActionPaaSApplicationCreated, iamv1.ActionPaaSApplicationCreate, "collection"},
		{auditv1.ActionPaaSApplicationLabelUpdated, iamv1.ActionPaaSApplicationLabelSet, "resource-proof"},
		{auditv1.ActionPaaSApplicationLabelDeleted, iamv1.ActionPaaSApplicationLabelDelete, "resource-proof"},
		{auditv1.ActionPaaSConfigurationCreated, iamv1.ActionPaaSConfigurationCreate, "collection"},
		{auditv1.ActionPaaSConfigurationRevisionCreated, iamv1.ActionPaaSConfigurationRevisionCreate, "collection"},
		{auditv1.ActionPaaSApplicationRevisionCreated, iamv1.ActionPaaSApplicationRevisionCreate, "collection"},
		{auditv1.ActionPaaSDeploymentCreated, iamv1.ActionPaaSDeploymentCreate, "collection"},
		{auditv1.ActionPaaSDeploymentUpdated, iamv1.ActionPaaSDeploymentUpdate, "resource-proof"},
		{auditv1.ActionPaaSDeploymentStopped, iamv1.ActionPaaSDeploymentStop, "resource-proof"},
		{auditv1.ActionPaaSDeploymentRolledBack, iamv1.ActionPaaSDeploymentRollback, "resource-proof"},
		{auditv1.ActionPaaSExecutionPoolCreated, iamv1.ActionPaaSExecutionPoolCreate, "resource-proof"},
		{auditv1.ActionPaaSExecutionTargetRegistered, iamv1.ActionPaaSExecutionTargetRegister, "resource-proof"},
		{auditv1.ActionPaaSExecutionTargetRegistered, iamv1.ActionPaaSNodeEnrollmentCreate, "collection"},
		{auditv1.ActionPaaSExecutionTargetDrained, iamv1.ActionPaaSExecutionTargetDrain, "resource-proof"},
		{auditv1.ActionPaaSExecutionTargetActivated, iamv1.ActionPaaSExecutionTargetActivate, "resource-proof"},
		{auditv1.ActionPaaSExecutionTargetRemoved, iamv1.ActionPaaSExecutionTargetRemove, "resource-proof"},
		{auditv1.ActionManagedServiceServiceActivationActivated, iamv1.ActionManagedServiceActivationActivate, "collection"},
		{auditv1.ActionManagedServiceQuotaEntitlementActivated, iamv1.ActionManagedServiceQuotaEntitlementActivate, "collection"},
		{auditv1.ActionManagedServiceInstallationCreated, iamv1.ActionManagedServiceInstallationCreate, "collection"},
		{auditv1.ActionManagedServiceInstallationReady, iamv1.ActionManagedServiceInstallationCreate, "collection"},
		{auditv1.ActionManagedServiceInstallationTerminationRequested, iamv1.ActionManagedServiceInstallationTerminate, "resource-proof"},
		{auditv1.ActionManagedServiceInstallationTerminated, iamv1.ActionManagedServiceInstallationTerminate, "resource-proof"},
		{auditv1.ActionDevOpsProjectCreated, iamv1.ActionDevOpsProjectCreate, "resource-proof"},
		{auditv1.ActionDevOpsSourceConnectionCreated, iamv1.ActionDevOpsSourceConnectionCreate, "resource-proof"},
		{auditv1.ActionDevOpsSourceConnectionUpdated, iamv1.ActionDevOpsSourceConnectionUpdate, "resource-proof"},
		{auditv1.ActionDevOpsSourceConnectionRecheckScheduled, iamv1.ActionDevOpsSourceConnectionRecheck, "resource-proof"},
		{auditv1.ActionDevOpsRepositoryBindingCreated, iamv1.ActionDevOpsRepositoryBindingCreate, "resource-proof"},
		{auditv1.ActionDevOpsRepositoryBindingUpdated, iamv1.ActionDevOpsRepositoryBindingUpdate, "resource-proof"},
		{auditv1.ActionDevOpsRepositoryBindingRecheckScheduled, iamv1.ActionDevOpsRepositoryBindingRecheck, "resource-proof"},
		{auditv1.ActionDevOpsPipelineCreated, iamv1.ActionDevOpsPipelineCreate, "resource-proof"},
		{auditv1.ActionDevOpsPipelineDraftUpdated, iamv1.ActionDevOpsPipelineUpdate, "resource-proof"},
		{auditv1.ActionDevOpsPipelineRunReplayed, iamv1.ActionDevOpsRunReplay, "pipeline-run-" + strings.Repeat("a", 48)},
		{auditv1.ActionDevOpsPipelineRunCancellationRequested, iamv1.ActionDevOpsRunCancel, "resource-proof"},
		{auditv1.ActionDevOpsPipelineRunLogsRead, iamv1.ActionDevOpsLogRead, "resource-proof"},
		{auditv1.ActionAuditRecordsRead, iamv1.ActionAuditRecordRead, "records"},
		{auditv1.ActionAuditIntegrityVerified, iamv1.ActionAuditIntegrityVerify, "chain"},
		{auditv1.ActionAuditPlatformRecordsRead, iamv1.ActionAuditPlatformRecordRead, "records"},
		{auditv1.ActionAuditPlatformIntegrityVerified, iamv1.ActionAuditPlatformIntegrityVerify, "chain"},
	} {
		t.Run(string(mapping.event), func(t *testing.T) {
			identity, event, evidence := historicalAuditFixture(mapping.event, mapping.action, mapping.resource)
			if mapping.event == auditv1.ActionDevOpsPipelineRunReplayed {
				event.Target.ID = "pipeline-run-" + strings.Repeat("b", 48)
				event.OperationID = auditv1.OperationID("operation-" + strings.Repeat("c", 64))
			}
			_, expected, err := auditv1.CanonicalizeEvent(mustAuditSource(t, mapping.event), event)
			got, proofErr := auditContentDigest(identity, event, evidence)
			if err != nil || proofErr != nil || got != expected {
				t.Fatalf("valid historical proof rejected: %v/%v", err, proofErr)
			}
			unmarked := evidence
			unmarked.DecisionContractVersion = 0
			if _, err := auditContentDigest(identity, event, unmarked); !errors.Is(err, ErrForbidden) {
				t.Fatal("missing fields alone granted legacy eligibility")
			}
			// Exercise the same immutable business fact with a separately stored v2
			// decision and exact frozen declaration, including a noncurrent revision.
			current := evidence
			decision := *evidence.Decision
			current.Decision = &decision
			current.DecisionContractVersion = 2
			action, id, mode, usage := auditDecisionTarget(event, decision.Action, decision.Resource.ID, 2)
			request := coreAuthorizationRequest(t, iamv1.AuthorizationRequest{Action: action,
				Resource:  iamv1.ResourceReference{Kind: decision.Resource.Kind, ID: id},
				RequestID: event.RequestID, CorrelationID: event.CorrelationID}, mode, usage)
			profile, found := iamv1.LookupAuthorizationProfile(request.Profile.Product)
			if !found {
				t.Fatal("missing fixture profile")
			}
			profile.Revision += 10 // Pure archived fixture, never registered or made current.
			_, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
			if err != nil {
				t.Fatal(err)
			}
			request.Profile.Revision, request.Profile.ContentDigest = profile.Revision, digest
			current.DecisionProfile = &profile
			decision.Profile, decision.Resource = &request.Profile, request.Resource
			decision.ResourceMode, decision.CollectionUsage, decision.CorrelationID = mode, usage, request.CorrelationID
			if got, err := auditContentDigest(identity, event, current); err != nil || got != expected {
				t.Fatalf("frozen v2 proof borrowed current head or changed fact: %v", err)
			}
			current.DecisionContractVersion = 6
			if got, err := auditContentDigest(identity, event, current); err != nil || got != expected {
				t.Fatalf("frozen v6 proof rejected: %v", err)
			}
			current.DecisionContractVersion = 7
			if got, err := auditContentDigest(identity, event, current); err != nil || got != expected {
				t.Fatalf("frozen v7 proof rejected: %v", err)
			}
			current.DecisionContractVersion = 2
			if _, supported := iamv1.LookupActionConditionDefinition(decision.Action, iamv1.ConditionRequestSourceIP); supported {
				withNetwork := current
				networkDecision := *current.Decision
				networkDecision.NetworkContext = &iamv1.AuthorizationNetworkContext{SourceIP: "192.0.2.10"}
				withNetwork.Decision = &networkDecision
				withNetwork.DecisionContractVersion = 5
				if got, err := auditContentDigest(identity, event, withNetwork); err != nil || got != expected {
					t.Fatalf("contract5 historical network fact rejected: %v", err)
				}

				legacyWithNetwork := withNetwork
				legacyWithNetwork.DecisionContractVersion = 4
				if _, err := auditContentDigest(identity, event, legacyWithNetwork); !errors.Is(err, ErrForbidden) {
					t.Fatal("contract4 borrowed the contract5 network context")
				}

				corruptNetwork := withNetwork
				corruptDecision := networkDecision
				corruptDecision.NetworkContext = &iamv1.AuthorizationNetworkContext{SourceIP: "192.0.2.010"}
				corruptNetwork.Decision = &corruptDecision
				if _, err := auditContentDigest(identity, event, corruptNetwork); !errors.Is(err, ErrForbidden) {
					t.Fatal("contract5 accepted a noncanonical historical network fact")
				}
			}
			if contract, _ := auditv1.ContractForAction(event.Action); contract.AccessKeyActorPermitted {
				keyProfile, _ := iamv1.LookupAuthorizationProfile(profile.Product)
				keyProfile.Revision = profile.Revision
				for index := range keyProfile.Actions {
					if keyProfile.Actions[index].Action == decision.Action {
						keyProfile.Actions[index].UserAuthenticationMethods = []iamv1.UserAuthenticationMethod{iamv1.UserAuthenticationLoginSession, iamv1.UserAuthenticationAccessKey}
					}
				}
				_, keyDigest, err := iamv1.CanonicalizeAuthorizationProfile(keyProfile)
				if err != nil {
					t.Fatal(err)
				}
				keyDecision := decision
				keyDecision.Subject = &iamv1.Subject{Type: iamv1.SubjectUser, ID: decision.Subject.ID, AccessKeyID: "key-forged-history"}
				keyDecision.Profile = &iamv1.AuthorizationProfileReference{Product: keyProfile.Product, Revision: keyProfile.Revision, ContentDigest: keyDigest}
				if iamv1.ValidateAuthorizationDecisionForProfile(keyDecision, keyProfile) != nil {
					t.Fatal("key history attack must have a self-consistent public declaration")
				}
				for _, contractVersion := range []int{2, 3} {
					forged := current
					forged.Decision, forged.DecisionProfile, forged.DecisionContractVersion = &keyDecision, &keyProfile, contractVersion
					if validHistoricalDecision(forged) {
						t.Fatal("pre-key protected contract acquired a credential lineage")
					}
				}
				keyEvidence := current
				keyEvidence.Decision, keyEvidence.DecisionProfile, keyEvidence.DecisionContractVersion = &keyDecision, &keyProfile, 4
				keyEvent := event
				keyEvent.Actor.AccessKeyID = string(keyDecision.Subject.AccessKeyID)
				keyEvidence.Event.Actor = keyEvent.Actor
				_, expectedKeyDigest, err := auditv1.CanonicalizeEvent(mustAuditSource(t, mapping.event), keyEvent)
				if digest, proofErr := auditContentDigest(identity, keyEvent, keyEvidence); err != nil || proofErr != nil || digest != expectedKeyDigest {
					t.Fatal("contract4 key attribution or archived carrier rejected", err, proofErr)
				}
				keyEvent.Actor.AccessKeyID = "another-key"
				if _, err := auditContentDigest(identity, keyEvent, keyEvidence); !errors.Is(err, ErrForbidden) {
					t.Fatal("key substitution borrowed historical authority")
				}
			}
			// Exact archive validation must also govern producer admission: a
			// coherent frozen declaration with a different caller cannot borrow
			// the current catalog's permission for this producer.
			wrongProducerProfile := profile
			wrongProducerProfile.CallingService = iamv1.ServiceIAM
			_, wrongProducerDigest, err := iamv1.CanonicalizeAuthorizationProfile(wrongProducerProfile)
			if err != nil {
				t.Fatal(err)
			}
			wrongProducerEvidence, wrongProducerDecision := current, *current.Decision
			wrongProducerReference := *current.Decision.Profile
			wrongProducerReference.ContentDigest = wrongProducerDigest
			wrongProducerDecision.Profile = &wrongProducerReference
			wrongProducerEvidence.Decision, wrongProducerEvidence.DecisionProfile = &wrongProducerDecision, &wrongProducerProfile
			if _, err := auditContentDigest(identity, event, wrongProducerEvidence); !errors.Is(err, ErrForbidden) {
				t.Fatal("historical producer borrowed current calling-service authority")
			}
			for name, mutate := range map[string]func(*AuditEvidence){
				"version absent":      func(e *AuditEvidence) { e.DecisionContractVersion = 0 },
				"version unknown":     func(e *AuditEvidence) { e.DecisionContractVersion = 8 },
				"downgrade to legacy": func(e *AuditEvidence) { e.DecisionContractVersion = 1 },
				"archive absent":      func(e *AuditEvidence) { e.DecisionProfile = nil },
				"profile absent":      func(e *AuditEvidence) { e.Decision.Profile = nil },
				"request correlation": func(e *AuditEvidence) { e.Decision.CorrelationID = "another-correlation" },
				"mode absent":         func(e *AuditEvidence) { e.Decision.ResourceMode = "" },
			} {
				t.Run("v2/"+name, func(t *testing.T) {
					changed := current
					copyDecision := *current.Decision
					changed.Decision = &copyDecision
					mutate(&changed)
					if _, err := auditContentDigest(identity, event, changed); !errors.Is(err, ErrForbidden) {
						t.Fatal("inconsistent protected contract accepted")
					}
				})
			}
			for name, attack := range map[string]func(*iamv1.ServiceIdentity, *auditv1.Event, *AuditEvidence){
				"producer purpose": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					i.Purpose = iamv1.ServiceInstallationVerifier
				},
				"producer installation": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					i.InstallationID = "installation-other"
				},
				"historical installation": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					a.InstallationID = "installation-other"
				},
				"event scope": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					if e.InstallationID != "" {
						e.InstallationID = "installation-other"
					} else {
						e.TenantID = "tenant-other"
					}
				},
				"actor": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) { e.Actor.ID = "principal-forged" },
				"decision id": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					e.IAMDecisionID = "decision-forged"
				},
				"request": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) { e.RequestID = "request-forged" },
				"correlation": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					e.CorrelationID = "correlation-forged"
				},
				"original decision": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) { a.Decision = nil },
				"original fact": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					a.Event.Target.ID = "decision-forged"
				},
				"before authority": func(i *iamv1.ServiceIdentity, e *auditv1.Event, a *AuditEvidence) {
					e.OccurredAt = a.Decision.DecidedAt.Add(-time.Microsecond)
				},
			} {
				t.Run(name, func(t *testing.T) {
					i, e, a := identity, event, evidence
					attack(&i, &e, &a)
					if _, err := auditContentDigest(i, e, a); !errors.Is(err, ErrForbidden) {
						t.Fatalf("forged proof error=%v", err)
					}
				})
			}
			wrongTarget := event
			wrongTarget.Target.ID = "resource-forged"
			_, err = auditContentDigest(identity, wrongTarget, evidence)
			if mapping.event == auditv1.ActionDevOpsPipelineRunReplayed {
				if !errors.Is(err, ErrForbidden) {
					t.Fatal("accepted malformed replay result")
				}
				wrongTarget.Target.ID = mapping.resource
				if _, err := auditContentDigest(identity, wrongTarget, evidence); !errors.Is(err, ErrForbidden) {
					t.Fatal("replay did not create a distinct run")
				}
				mismatch := evidence
				wrongDecision := *evidence.Decision
				wrongDecision.Action = iamv1.ActionDevOpsRunCancel
				mismatch.Decision = &wrongDecision
				if _, err := auditContentDigest(identity, event, mismatch); !errors.Is(err, ErrForbidden) {
					t.Fatal("cancellation authority was reused for replay")
				}
			}
			if mapping.resource == "resource-proof" && !errors.Is(err, ErrForbidden) {
				t.Fatal("exact-target decision admitted a substituted resource")
			}
			if mapping.resource == "collection" && err != nil {
				t.Fatal("collection authority was incorrectly claimed to bind a final target")
			}
			// This is intentionally not a source transaction/payload receipt. The
			// immutable authority is proved; payload/Operation truth stays at source.
			changedPayload := event
			changedPayload.RequestDigest = "sha256:" + strings.Repeat("b", 64)
			if _, err := auditContentDigest(identity, changedPayload, evidence); err != nil {
				t.Fatal("proof exceeded its declared historical authority boundary")
			}
		})
	}
}

func TestAuditProofDevOpsActivationUsesParentPipelineAuthority(t *testing.T) {
	identity, event, evidence := historicalAuditFixture(
		auditv1.ActionDevOpsPipelineRevisionActivated,
		iamv1.ActionDevOpsPipelineActivate,
		"pipeline-parent",
	)
	event.Target.ID = "pipeline-revision-result"
	_, expected, err := auditv1.CanonicalizeEvent(auditv1.SourceDevOps, event)
	if got, proofErr := auditContentDigest(identity, event, evidence); err != nil || proofErr != nil || got != expected {
		t.Fatalf("parent Pipeline activation proof rejected: digest=%q canonical=%v proof=%v", got, err, proofErr)
	}

	// The source transaction/outbox, not IAM's original decision, binds the
	// resulting immutable revision. IAM still fixes the action, caller, parent
	// resource kind, request, actor, tenant, and historical product profile.
	otherRevision := event
	otherRevision.Target.ID = "pipeline-revision-another"
	if _, err := auditContentDigest(identity, otherRevision, evidence); err != nil {
		t.Fatal("IAM incorrectly claimed the final revision payload was decision-bound", err)
	}
	wrongAction := evidence
	decision := *evidence.Decision
	wrongAction.Decision = &decision
	wrongAction.Decision.Action = iamv1.ActionDevOpsPipelineUpdate
	if _, err := auditContentDigest(identity, event, wrongAction); !errors.Is(err, ErrForbidden) {
		t.Fatal("pipeline update authority was reused for activation")
	}
	wrongKind := evidence
	decision = *evidence.Decision
	wrongKind.Decision = &decision
	wrongKind.Decision.Resource.Kind = iamv1.ResourcePipelineRun
	if _, err := auditContentDigest(identity, event, wrongKind); !errors.Is(err, ErrForbidden) {
		t.Fatal("non-Pipeline authority was reused for revision activation")
	}
}

func TestAuditProofDevOpsSystemFactsUseClosedProducerScope(t *testing.T) {
	for _, action := range []auditv1.Action{
		auditv1.ActionDevOpsSourceConnectionHealthTransitioned,
		auditv1.ActionDevOpsRepositoryBindingHealthTransitioned,
		auditv1.ActionDevOpsSourceEventAdmitted,
		auditv1.ActionDevOpsPipelineRunCreated,
		auditv1.ActionDevOpsPipelineRunCompleted,
	} {
		t.Run(string(action), func(t *testing.T) {
			contract, known := auditv1.ContractForAction(action)
			if !known || len(contract.SystemActorIDs) == 0 {
				t.Fatal("DevOps SYSTEM fact lacks a closed actor catalog")
			}
			identity := iamv1.ServiceIdentity{
				APIVersion: iamv1.APIVersion, Kind: "ServiceIdentity",
				InstallationID: "installation-proof", AccountID: "tenant-platform",
				PrincipalID: "service-devops", Purpose: iamv1.ServiceDevOps,
			}
			event := auditv1.Event{
				APIVersion: auditv1.APIVersion, Kind: "AuditEvent", EventID: "event-system-proof",
				TenantID: "tenant-customer", Actor: auditv1.ActorReference{Type: auditv1.ActorSystem, ID: contract.SystemActorIDs[0]},
				Action: action, Target: auditv1.TargetReference{Kind: contract.Target, ID: "resource-proof"},
				Result: contract.Results[0], RequestDigest: "sha256:" + strings.Repeat("a", 64),
				RequestID: "request-proof", CorrelationID: "correlation-proof", OperationID: "operation-proof",
				OccurredAt: time.Date(2026, 10, 25, 1, 2, 3, 0, time.UTC),
			}
			if contract.OutcomeRequired {
				event.Outcome, event.Reason = auditv1.OutcomeSucceeded, auditv1.ReasonCompleted
			}
			evidence := AuditEvidence{InstallationID: identity.InstallationID, ScopeOnly: true}
			_, expected, canonicalErr := auditv1.CanonicalizeEvent(auditv1.SourceDevOps, event)
			if got, err := auditContentDigest(identity, event, evidence); canonicalErr != nil || err != nil || got != expected {
				t.Fatalf("closed SYSTEM fact rejected: digest=%q canonical=%v proof=%v", got, canonicalErr, err)
			}
			for _, actorID := range contract.SystemActorIDs {
				candidate := event
				candidate.Actor.ID = actorID
				if _, err := auditContentDigest(identity, candidate, evidence); err != nil {
					t.Fatalf("declared SYSTEM actor %q rejected: %v", actorID, err)
				}
			}
			for name, mutate := range map[string]func(*iamv1.ServiceIdentity, *auditv1.Event, *AuditEvidence){
				"producer": func(value *iamv1.ServiceIdentity, _ *auditv1.Event, _ *AuditEvidence) {
					value.Purpose = iamv1.ServicePaaS
				},
				"installation": func(_ *iamv1.ServiceIdentity, _ *auditv1.Event, proof *AuditEvidence) {
					proof.InstallationID = "installation-other"
				},
				"scope proof": func(_ *iamv1.ServiceIdentity, _ *auditv1.Event, proof *AuditEvidence) { proof.ScopeOnly = false },
				"actor type": func(_ *iamv1.ServiceIdentity, fact *auditv1.Event, _ *AuditEvidence) {
					fact.Actor.Type = auditv1.ActorUser
				},
				"actor id": func(_ *iamv1.ServiceIdentity, fact *auditv1.Event, _ *AuditEvidence) { fact.Actor.ID = "system-forged" },
				"decision": func(_ *iamv1.ServiceIdentity, fact *auditv1.Event, _ *AuditEvidence) {
					fact.IAMDecisionID = "decision-forged"
				},
			} {
				t.Run(name, func(t *testing.T) {
					candidateIdentity, candidateEvent, candidateEvidence := identity, event, evidence
					mutate(&candidateIdentity, &candidateEvent, &candidateEvidence)
					if _, err := auditContentDigest(candidateIdentity, candidateEvent, candidateEvidence); !errors.Is(err, ErrForbidden) {
						t.Fatalf("forged source-owned fact accepted: %v", err)
					}
				})
			}
		})
	}

	identity, event, evidence := historicalAuditFixture(
		auditv1.ActionDevOpsProjectCreated,
		iamv1.ActionDevOpsProjectCreate,
		"resource-proof",
	)
	evidence.Event, evidence.Decision, evidence.DecisionProfile = auditv1.Event{}, nil, nil
	evidence.DecisionContractVersion, evidence.ScopeOnly = 0, true
	event.IAMDecisionID = ""
	event.Actor = auditv1.ActorReference{Type: auditv1.ActorSystem, ID: "system-devops-source-ingress"}
	if _, err := auditContentDigest(identity, event, evidence); !errors.Is(err, ErrForbidden) {
		t.Fatal("user-authorized DevOps mutation was downgraded to producer scope")
	}
}

func TestAuditProofServiceActivationRetainsRoleSessionLineage(t *testing.T) {
	identity, event, evidence := historicalAuditFixture(
		auditv1.ActionManagedServiceServiceActivationActivated,
		iamv1.ActionManagedServiceActivationActivate,
		"collection",
	)
	request := coreAuthorizationRequest(t, iamv1.AuthorizationRequest{
		Action:        iamv1.ActionManagedServiceActivationActivate,
		Resource:      iamv1.ResourceReference{Kind: iamv1.ResourceServiceActivation, ID: "collection"},
		RequestID:     event.RequestID,
		CorrelationID: event.CorrelationID,
	}, iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionCreate)
	profile, found := iamv1.LookupAuthorizationProfile(iamv1.ProductManagedService)
	if !found {
		t.Fatal("managed-service authorization profile is absent")
	}
	roleSession := &iamv1.RoleSessionReference{
		SessionID:    "role-session-proof",
		SourceUserID: "principal-source",
	}
	decision := *evidence.Decision
	decision.Subject = &iamv1.Subject{Type: iamv1.SubjectRole, ID: "role-service-activation", RoleSession: roleSession}
	decision.Profile = &request.Profile
	decision.ResourceMode = request.ResourceMode
	decision.CollectionUsage = request.CollectionUsage
	decision.CorrelationID = request.CorrelationID
	evidence.Decision = &decision
	evidence.DecisionProfile = &profile
	evidence.DecisionContractVersion = 7
	event.Actor = auditv1.ActorReference{Type: auditv1.ActorRole, ID: "role-service-activation", RoleSession: &auditv1.RoleSessionReference{
		SessionID:    string(roleSession.SessionID),
		SourceUserID: auditv1.ActorID(roleSession.SourceUserID),
	}}
	evidence.Event.Actor = event.Actor

	_, expected, err := auditv1.CanonicalizeEvent(auditv1.SourcePaaS, event)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := auditContentDigest(identity, event, evidence); err != nil || got != expected {
		t.Fatalf("role service-activation proof rejected or changed digest: digest=%q err=%v", got, err)
	}

	for name, forge := range map[string]func(*auditv1.Event){
		"session": func(candidate *auditv1.Event) { candidate.Actor.RoleSession.SessionID = "role-session-forged" },
		"source":  func(candidate *auditv1.Event) { candidate.Actor.RoleSession.SourceUserID = "principal-forged" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := event
			lineage := *event.Actor.RoleSession
			candidate.Actor.RoleSession = &lineage
			forge(&candidate)
			if _, err := auditContentDigest(identity, candidate, evidence); !errors.Is(err, ErrForbidden) {
				t.Fatalf("forged role lineage was admitted: %v", err)
			}
		})
	}
}

func TestAuditProofEnrollmentCannotAuthorizeAnotherMutation(t *testing.T) {
	identity, event, evidence := historicalAuditFixture(auditv1.ActionPaaSExecutionTargetRegistered, iamv1.ActionPaaSNodeEnrollmentCreate, "collection")
	for name, attack := range map[string]func(*auditv1.Event, *AuditEvidence){
		"read ceremony": func(_ *auditv1.Event, proof *AuditEvidence) {
			proof.Decision.Action = iamv1.ActionPaaSNodeEnrollmentRead
		},
		"revoke ceremony": func(_ *auditv1.Event, proof *AuditEvidence) {
			proof.Decision.Action = iamv1.ActionPaaSNodeEnrollmentRevoke
		},
		"regenerate ceremony": func(_ *auditv1.Event, proof *AuditEvidence) {
			proof.Decision.Action = iamv1.ActionPaaSNodeEnrollmentRegenerate
		},
		"wrong original ID": func(_ *auditv1.Event, proof *AuditEvidence) { proof.Decision.Resource.ID = "enrollment-forged" },
		"wrong original kind": func(_ *auditv1.Event, proof *AuditEvidence) {
			proof.Decision.Resource.Kind = iamv1.ResourceExecutionTarget
		},
		"drain target": func(event *auditv1.Event, _ *AuditEvidence) { event.Action = auditv1.ActionPaaSExecutionTargetDrained },
		"activate target": func(event *auditv1.Event, _ *AuditEvidence) {
			event.Action = auditv1.ActionPaaSExecutionTargetActivated
		},
		"remove target": func(event *auditv1.Event, _ *AuditEvidence) { event.Action = auditv1.ActionPaaSExecutionTargetRemoved },
	} {
		t.Run(name, func(t *testing.T) {
			forged, proof := event, evidence
			decision := *evidence.Decision
			proof.Decision = &decision
			attack(&forged, &proof)
			if _, err := auditContentDigest(identity, forged, proof); !errors.Is(err, ErrForbidden) {
				t.Fatalf("unrelated enrollment proof accepted: %v", err)
			}
		})
	}
}

func TestAuditProofVerifierIsNotGenericServiceAuthority(t *testing.T) {
	for _, probe := range []struct {
		event  auditv1.Action
		target string
	}{
		{auditv1.ActionPaaSApplicationCreated, "installation-verification-app-"},
		{auditv1.ActionPaaSConfigurationCreated, "installation-verification-config-"},
		{auditv1.ActionPaaSConfigurationRevisionCreated, "installation-verification-config-rev-"},
		{auditv1.ActionPaaSApplicationRevisionCreated, "installation-verification-app-rev-"},
		{auditv1.ActionPaaSDeploymentCreated, "installation-verification-deploy-"},
		{auditv1.ActionPaaSDeploymentUpdated, "installation-verification-deploy-"},
		{auditv1.ActionAuditIntegrityVerified, "installation-verification"},
	} {
		t.Run(string(probe.event), func(t *testing.T) {
			identity, event, evidence := historicalAuditFixture(probe.event, iamv1.ActionInstallationVerify, "installation-proof")
			event.TenantID = auditv1.TenantID(identity.AccountID)
			event.Actor = auditv1.ActorReference{Type: auditv1.ActorServiceAccount, ID: "service-verifier"}
			event.Target.ID = probe.target
			if probe.event != auditv1.ActionAuditIntegrityVerified {
				event.Target.ID += strings.Repeat("a", 24)
			}
			evidence.Decision.TenantID = identity.AccountID
			evidence.Decision.Subject = &iamv1.Subject{Type: iamv1.SubjectServiceAccount, ID: "service-verifier"}
			evidence.Event.TenantID = event.TenantID
			evidence.Event.Actor = event.Actor
			evidence.VerifierPrincipalID = "service-verifier"
			if _, err := auditContentDigest(identity, event, evidence); err != nil {
				t.Fatalf("fixed verifier fact rejected: %v", err)
			}
			wrong := event
			wrong.Target.ID = "arbitrary-business-resource"
			if _, err := auditContentDigest(identity, wrong, evidence); !errors.Is(err, ErrForbidden) {
				t.Fatal("probe authorized ordinary business target")
			}
			evidence.VerifierPrincipalID = "service-arbitrary"
			if _, err := auditContentDigest(identity, event, evidence); !errors.Is(err, ErrForbidden) {
				t.Fatal("ordinary service impersonated installation verifier")
			}
		})
	}
}

func historicalAuditFixture(eventAction auditv1.Action, decisionAction iamv1.Action, resource string) (iamv1.ServiceIdentity, auditv1.Event, AuditEvidence) {
	now := time.Date(2026, 8, 27, 5, 6, 7, 0, time.UTC)
	contract, _ := auditv1.ContractForAction(eventAction)
	resourceKind, _ := iamv1.ResourceKindForAction(decisionAction)
	identity := iamv1.ServiceIdentity{APIVersion: iamv1.APIVersion, Kind: "ServiceIdentity", InstallationID: "installation-proof", AccountID: "tenant-platform", PrincipalID: "service-producer", Purpose: iamv1.ServicePaaS}
	if contract.Source == auditv1.SourceAudit {
		identity.Purpose = iamv1.ServiceAudit
	} else if contract.Source == auditv1.SourceDevOps {
		identity.Purpose = iamv1.ServiceDevOps
	}
	decision := iamv1.AuthorizationDecision{APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision", ID: "decision-proof", Allowed: true, Reason: iamv1.DecisionAllowed, TenantID: "tenant-customer", Subject: &iamv1.Subject{Type: iamv1.SubjectUser, ID: "principal-actor"}, Action: decisionAction, Resource: iamv1.ResourceReference{Kind: resourceKind, ID: resource}, RequestID: "request-proof", DecidedAt: now}
	event := auditv1.Event{APIVersion: auditv1.APIVersion, Kind: "AuditEvent", EventID: "event-proof", TenantID: auditv1.TenantID(decision.TenantID), Actor: auditv1.ActorReference{Type: auditv1.ActorUser, ID: "principal-actor"}, IAMDecisionID: "decision-proof", Action: eventAction, Target: auditv1.TargetReference{Kind: contract.Target, ID: "resource-proof"}, Result: contract.Results[0], RequestDigest: "sha256:" + strings.Repeat("a", 64), RequestID: "request-proof", CorrelationID: "correlation-proof", OccurredAt: now.Add(time.Second)}
	if contract.OperationRequired {
		event.OperationID = "operation-proof"
	}
	if resource == "records" || resource == "chain" {
		event.Target.ID = resource
	}
	if contract.PlatformOnly {
		event.TenantID = ""
		event.InstallationID = identity.InstallationID
		decision.TenantID = ""
		decision.InstallationID = identity.InstallationID
	}
	original := event
	original.EventID = "event-original"
	original.Action = auditv1.ActionIAMAuthorizationDecided
	original.Target = auditv1.TargetReference{Kind: auditv1.TargetAuthorizationDecision, ID: "decision-proof"}
	original.Result = auditv1.ResultAllowed
	original.OperationID = ""
	original.OccurredAt = now
	original.InstallationID = ""
	if contract.PlatformOnly {
		original.TenantID = auditv1.TenantID(identity.AccountID)
	}
	return identity, event, AuditEvidence{InstallationID: identity.InstallationID, Event: original, Decision: &decision, DecisionContractVersion: 1}
}

func mustAuditSource(t *testing.T, action auditv1.Action) auditv1.Source {
	t.Helper()
	contract, known := auditv1.ContractForAction(action)
	if !known {
		t.Fatal("unknown Audit action")
	}
	return contract.Source
}

func TestPasswordChangeRetainsCurrentAndHonorsEffectiveSessionPolicy(t *testing.T) {
	keep, revoke := false, true
	for _, scenario := range []struct {
		name       string
		forced     bool
		option     *bool
		otherValid bool
	}{
		{"forced overrides false", true, &keep, false},
		{"ordinary defaults true", false, nil, false},
		{"ordinary explicit true", false, &revoke, false},
		{"ordinary explicit false", false, &keep, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			repository := &coreRepository{transaction: newCoreTransaction()}
			sequence := 0
			service, err := newCoreAuthority(repository, Config{NewID: func(prefix string) (string, error) {
				sequence++
				return fmt.Sprintf("%s-policy-%d", prefix, sequence), nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			document := coreBootstrap(t)
			if _, err := service.Bootstrap(context.Background(), document); err != nil {
				t.Fatal(err)
			}
			// This is the unit fixture for ordinary versus required replacement;
			// real first-login/reset/recovery transitions are owned by the PG gate.
			principal := repository.transaction.users[document.Administrator.ID]
			principal.MustChangePassword = scenario.forced
			repository.transaction.users[principal.ID] = principal
			repository.transaction.principal = principal
			login := func() iamv1.LoginResponse {
				t.Helper()
				result, err := service.Login(context.Background(), iamv1.LoginRequest{
					LoginName: "admin", Password: document.Administrator.Password, RequestID: "request-policy-login",
				})
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			current, other, loggedOut := login(), login(), login()
			if _, err := service.Logout(context.Background(), loggedOut.Credential, iamv1.LogoutRequest{RequestID: "request-policy-logout"}); err != nil {
				t.Fatal(err)
			}
			if _, err := service.ChangePassword(context.Background(), current.Credential, iamv1.ChangePasswordRequest{
				CurrentPassword: document.Administrator.Password, NewPassword: coreSecret(t, "Policy-Replacement-Password-73!"),
				RequestID: "request-policy-change", RevokeOtherSessions: scenario.option,
			}); err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				session iamv1.LoginResponse
				valid   bool
			}{{current, true}, {other, scenario.otherValid}, {loggedOut, false}} {
				decision, err := service.Authorize(context.Background(), coreServiceCredential(t, document, iamv1.ServicePaaS), check.session.Credential,
					coreAuthorizationRequest(t, iamv1.AuthorizationRequest{Action: iamv1.ActionPaaSApplicationRead, Resource: iamv1.ResourceReference{Kind: iamv1.ResourceApplication, ID: "application-policy"}, RequestID: "request-policy-authorize", CorrelationID: "correlation-policy"}, iamv1.AuthorizationResourceInstance, ""))
				if check.valid && (err != nil || !decision.Allowed) || !check.valid && !errors.Is(err, ErrUnauthenticated) {
					t.Fatalf("password policy current=%t valid=%t allowed=%t error=%v", check.session.Session.ID == current.Session.ID, check.valid, decision.Allowed, err)
				}
			}
		})
	}
}

func TestBootstrapReplayUsesSealedInputWithoutReadmittingItsPassword(t *testing.T) {
	repository := &coreRepository{transaction: newCoreTransaction()}
	service, err := newCoreAuthority(repository, Config{})
	if err != nil {
		t.Fatal(err)
	}
	document := coreBootstrap(t)
	if _, err := service.Bootstrap(t.Context(), document); err != nil {
		t.Fatal(err)
	}
	// This unit fixture describes a real predecessor-shaped sealed document;
	// retained-binary PostgreSQL coverage owns proof of its actual creation.
	document.Administrator.Password = coreSecret(t, "Old-Secret-49!")
	digest, err := iamv1.BootstrapDigest(document)
	if err != nil {
		t.Fatal(err)
	}
	tx := repository.transaction
	tx.status.ContentDigest, tx.contentDigest = digest, digest
	original, hash := tx.status, tx.passwords[document.Administrator.ID]
	service.passwords = authority.NewPasswordHasher(bytes.NewReader(nil))
	result, err := service.Bootstrap(t.Context(), document)
	if err != nil || result != original || tx.passwords[document.Administrator.ID] != hash {
		t.Fatal("exact sealed replay re-admitted or replaced its old password", err)
	}
	variant := document
	variant.Administrator.DisplayName = "Different initial owner"
	if _, err := service.Bootstrap(t.Context(), variant); !errors.Is(err, ErrConflict) {
		t.Fatal("different bootstrap input acquired the historical replay path", err)
	}
	if tx.status != original || tx.passwords[document.Administrator.ID] != hash {
		t.Fatal("conflicting bootstrap changed existing authority")
	}
	fresh := &coreRepository{transaction: newCoreTransaction()}
	service, err = newCoreAuthority(fresh, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Bootstrap(t.Context(), document); !errors.Is(err, ErrInvalidArgument) || fresh.transaction.contentDigest != "" {
		t.Fatal("missing receipt allowed a new weak bootstrap", err)
	}
}

func TestServiceProfileProbeRequiresCurrentCallerAndCreatesNoAuthority(t *testing.T) {
	tx := newCoreTransaction()
	svc, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	doc := coreBootstrap(t)
	if _, err := svc.Bootstrap(t.Context(), doc); err != nil {
		t.Fatal(err)
	}
	cred := coreServiceCredential(t, doc, iamv1.ServicePaaS)
	other := coreServiceCredential(t, doc, iamv1.ServiceAudit)
	profile, ok := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	_, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
	if !ok || err != nil {
		t.Fatal(err)
	}
	ref := iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest}
	before := len(tx.authorizations)
	if got, e := svc.VerifyServiceProfile(t.Context(), cred, ref); e != nil || got.Purpose != iamv1.ServicePaaS {
		t.Fatal("matching service", e)
	}
	reject := func(c iamv1.Secret, r iamv1.AuthorizationProfileReference, want error) {
		t.Helper()
		if got, e := svc.VerifyServiceProfile(t.Context(), c, r); !errors.Is(e, want) || got != (iamv1.ServiceIdentity{}) {
			t.Fatal("unexpected authority", e)
		}
	}
	reject(other, ref, ErrInvalidArgument)
	reject(coreSecret(t, "unknown-service-credential"), ref, ErrUnauthenticated)
	stale := ref
	stale.Revision--
	reject(cred, stale, ErrInvalidArgument)
	altered := ref
	altered.ContentDigest = "sha256:" + strings.Repeat("1", 64)
	reject(cred, altered, ErrInvalidArgument)
	tx.profileErr = ErrUnavailable
	reject(cred, ref, ErrUnavailable)
	if len(tx.authorizations) != before || len(tx.sessions) != 0 || len(tx.roleSessions) != 0 {
		t.Fatal("probe issued authority")
	}
}

func TestIAMCoreUsecasesBindCredentialsAndRecordClosedAuthorization(t *testing.T) {
	repository := &coreRepository{transaction: newCoreTransaction()}
	sequence := 0
	service, err := newCoreAuthority(repository, Config{
		SessionLifetime: time.Hour,
		NewID: func(prefix string) (string, error) {
			sequence++
			return fmt.Sprintf("%s-test-%d", prefix, sequence), nil
		},
	})
	if err != nil {
		t.Fatalf("create IAM authority: %v", err)
	}
	document := coreBootstrap(t)
	status, err := service.Bootstrap(context.Background(), document)
	if err != nil || status.State != iamv1.BootstrapReady {
		t.Fatalf("bootstrap IAM: status=%#v err=%v", status, err)
	}
	replayed, err := service.Bootstrap(context.Background(), document)
	if err != nil || replayed != status {
		t.Fatalf("replay IAM bootstrap: status=%#v err=%v", replayed, err)
	}

	paasCredential := coreServiceCredential(t, document, iamv1.ServicePaaS)
	storedStatus, err := service.BootstrapStatus(context.Background(), paasCredential)
	if err != nil || storedStatus != status {
		t.Fatalf("read IAM bootstrap status: status=%#v err=%v", storedStatus, err)
	}
	identity, err := service.ServiceIdentity(context.Background(), paasCredential)
	if err != nil || identity.Purpose != iamv1.ServicePaaS || identity.PrincipalID != "service-paas" {
		t.Fatalf("resolve PaaS service identity: identity=%#v err=%v", identity, err)
	}
	verifierCredential := coreServiceCredential(t, document, iamv1.ServiceInstallationVerifier)
	verificationRequest := coreAuthorizationRequest(t, iamv1.AuthorizationRequest{
		Action: iamv1.ActionInstallationVerify,
		Resource: iamv1.ResourceReference{
			Kind: iamv1.ResourceInstallation, ID: document.InstallationID,
		},
		RequestID: "request-installation-verify", CorrelationID: "correlation-installation-verify",
	}, iamv1.AuthorizationResourceInstance, "")
	verificationDecision, err := service.VerifyInstallation(
		context.Background(), verifierCredential, verificationRequest,
	)
	if err != nil || !verificationDecision.Allowed || verificationDecision.Subject == nil ||
		verificationDecision.Subject.Type != iamv1.SubjectServiceAccount ||
		verificationDecision.Subject.ID != "service-verifier" {
		t.Fatalf("installation verification decision=%#v err=%v", verificationDecision, err)
	}
	verificationRequest.Resource.ID = "installation-other"
	verificationRequest.RequestID = "request-installation-other"
	verificationRequest.CorrelationID = verificationRequest.RequestID
	verificationDecision, err = service.VerifyInstallation(
		context.Background(), verifierCredential, verificationRequest,
	)
	if err != nil || verificationDecision.Allowed {
		t.Fatalf("cross-installation verification decision=%#v err=%v", verificationDecision, err)
	}
	verificationRequest.Resource.ID = document.InstallationID

	wrongPassword := coreSecret(t, "Wrong-Admin-Password-73!")
	if _, err := service.Login(context.Background(), iamv1.LoginRequest{
		LoginName: "admin", Password: wrongPassword, RequestID: "request-login-wrong",
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("wrong password error = %v, want unauthenticated", err)
	}
	login, err := service.Login(context.Background(), iamv1.LoginRequest{
		LoginName: "admin",
		Password:  document.Administrator.Password,
		RequestID: "request-login",
	})
	if err != nil {
		t.Fatalf("log in initial administrator: %v", err)
	}
	if !login.MustChangePassword {
		t.Fatal("initial administrator login did not require a password change")
	}
	request := coreAuthorizationRequest(t, iamv1.AuthorizationRequest{
		Action:        iamv1.ActionPaaSApplicationCreate,
		Resource:      iamv1.ResourceReference{Kind: iamv1.ResourceApplication, ID: "collection"},
		RequestID:     "request-authorize-before-password",
		CorrelationID: "correlation-authorize-before-password",
	}, iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionCreate)
	decision, err := service.Authorize(
		context.Background(),
		paasCredential,
		login.Credential,
		request,
	)
	if err != nil || decision.Allowed {
		t.Fatalf("initial administrator decision = %#v err=%v, want deny", decision, err)
	}

	changed, err := service.ChangePassword(context.Background(), login.Credential, iamv1.ChangePasswordRequest{
		CurrentPassword: document.Administrator.Password,
		NewPassword:     coreSecret(t, "Changed-Admin-Password-73!"),
		RequestID:       "request-admin-password-change",
	})
	if err != nil || !changed.BootstrapFileRetirable || changed.ChangedAt != repository.transaction.now {
		t.Fatalf("change bootstrap administrator password: response=%#v err=%v", changed, err)
	}
	resolved, err := service.ResolveAuthorizationSubject(
		context.Background(), paasCredential, login.Credential,
		iamv1.ResolveAuthorizationSubjectRequest{Profile: request.Profile},
	)
	if err != nil || resolved.TenantID != "organization-example" ||
		resolved.Subject != (iamv1.Subject{Type: iamv1.SubjectUser, ID: "principal-admin"}) ||
		resolved.Profile != request.Profile {
		t.Fatalf("resolve current PaaS subject: context=%#v err=%v", resolved, err)
	}
	if _, err := service.ResolveAuthorizationSubject(
		context.Background(), coreServiceCredential(t, document, iamv1.ServiceAudit), login.Credential,
		iamv1.ResolveAuthorizationSubjectRequest{Profile: request.Profile},
	); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Audit service resolved a PaaS subject: %v", err)
	}
	staleProfile := request.Profile
	staleProfile.Revision--
	if _, err := service.ResolveAuthorizationSubject(
		context.Background(), paasCredential, login.Credential,
		iamv1.ResolveAuthorizationSubjectRequest{Profile: staleProfile},
	); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("stale Profile resolved a subject: %v", err)
	}
	request.RequestID = "request-authorize-allowed"
	request.CorrelationID = "correlation-authorize-allowed"
	decision, err = service.Authorize(
		context.Background(),
		paasCredential,
		login.Credential,
		request,
	)
	if err != nil || !decision.Allowed || decision.TenantID != "organization-example" ||
		decision.Subject == nil || decision.Subject.ID != "principal-admin" {
		t.Fatalf("PaaS decision = %#v err=%v, want allowed", decision, err)
	}
	beforeDiagnosis := len(repository.transaction.authorizations)
	diagnosis, err := service.DiagnoseAuthorization(context.Background(), paasCredential, login.Credential, request)
	if err != nil || diagnosis.Outcome != iamv1.AccessDiagnosisAllowed || diagnosis.TenantID != "organization-example" ||
		diagnosis.Subject != (iamv1.Subject{Type: iamv1.SubjectUser, ID: "principal-admin"}) ||
		len(diagnosis.Sources) == 0 || len(repository.transaction.authorizations) != beforeDiagnosis {
		t.Fatalf("current access diagnosis=%#v mutations=%d err=%v", diagnosis, len(repository.transaction.authorizations)-beforeDiagnosis, err)
	}
	diagnosis, err = service.DiagnoseAuthorization(context.Background(), coreServiceCredential(t, document, iamv1.ServiceAudit), login.Credential, request)
	if err != nil || diagnosis.Outcome != iamv1.AccessDiagnosisDenied ||
		!slices.Contains(diagnosis.Reasons, iamv1.AccessDiagnosisCallingServiceUnsupported) ||
		len(repository.transaction.authorizations) != beforeDiagnosis {
		t.Fatalf("wrong-service diagnosis=%#v mutations=%d err=%v", diagnosis, len(repository.transaction.authorizations)-beforeDiagnosis, err)
	}
	batch := iamv1.AuthorizationBatchRequest{Requests: make([]iamv1.AuthorizationRequest, 2)}
	for index, sample := range []struct{ resource, requestID string }{{"offering-a", "request-batch-a"}, {"offering-b", "request-batch-b"}} {
		batch.Requests[index], err = iamv1.NewAuthorizationRequest(
			iamv1.ActionManagedServiceOfferingRead,
			iamv1.ResourceReference{Kind: iamv1.ResourceServiceOffering, ID: sample.resource},
			iamv1.AuthorizationResourceInstance, "", sample.requestID, "correlation-batch",
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	beforeBatch := len(repository.transaction.authorizations)
	batchDecision, err := service.AuthorizeBatch(context.Background(), paasCredential, login.Credential, batch)
	if err != nil || batchDecision.TenantID != "organization-example" || batchDecision.Subject.ID != "principal-admin" ||
		len(batchDecision.Decisions) != len(batch.Requests) || len(repository.transaction.authorizations) != beforeBatch+len(batch.Requests) {
		t.Fatalf("batch decision=%#v mutations=%d err=%v", batchDecision, len(repository.transaction.authorizations)-beforeBatch, err)
	}
	for index, item := range batchDecision.Decisions {
		mutation := repository.transaction.authorizations[beforeBatch+index]
		if !item.Allowed || item.DecidedAt != batchDecision.DecidedAt || item.TenantID != batchDecision.TenantID ||
			item.Subject == nil || *item.Subject != batchDecision.Subject || item.RequestID != batch.Requests[index].RequestID ||
			!reflect.DeepEqual(mutation.Request, batch.Requests[index]) || mutation.AuditEvent.RequestID != batch.Requests[index].RequestID ||
			mutation.AuditEvent.CorrelationID != batchDecision.CorrelationID {
			t.Fatalf("batch item %d was not bound to one snapshot and immutable fact: item=%#v mutation=%#v", index, item, mutation)
		}
		if index > 0 && item.ID == batchDecision.Decisions[index-1].ID {
			t.Fatal("batch items reused one authorization decision")
		}
	}
	repository.transaction.profileErr = ErrUnavailable
	beforeProfileFailure := len(repository.transaction.authorizations)
	if _, err := service.AuthorizeBatch(context.Background(), paasCredential, login.Credential, batch); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("batch with unavailable current profiles err=%v, want unavailable", err)
	}
	if len(repository.transaction.authorizations) != beforeProfileFailure {
		t.Fatal("batch with unavailable current profiles persisted a partial decision")
	}
	repository.transaction.profileErr = nil
	// This workflow intentionally has no directory key. Even an authorized
	// administrator cannot fall back to raw IDs or an in-memory signing key.
	if _, err := service.ListGroups(context.Background(), login.Credential, "", "request-no-cursor-key"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unconfigured directory did not fail closed")
	}

	request.RequestID = "request-authorize-wrong-service"
	request.CorrelationID = "correlation-authorize-wrong-service"
	decision, err = service.Authorize(
		context.Background(),
		coreServiceCredential(t, document, iamv1.ServiceAudit),
		login.Credential,
		request,
	)
	if err != nil || decision.Allowed {
		t.Fatalf("Audit-to-PaaS decision = %#v err=%v, want deny", decision, err)
	}

	created, err := service.CreateUser(context.Background(), login.Credential, iamv1.CreateUserRequest{
		LoginName:       "developer",
		DisplayName:     "Platform Developer",
		InitialPassword: coreSecret(t, "Initial-Developer-Password-84!"),
		RequestID:       "request-create-developer",
	})
	if err != nil || created.LoginName != "developer" || !created.MustChangePassword {
		t.Fatalf("create organization user: principal=%#v err=%v", created, err)
	}
	binding, err := service.CreatePolicyAttachment(context.Background(), login.Credential, iamv1.CreatePolicyAttachmentRequest{
		Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: string(created.ID)},
		PolicyID: iamv1.SystemPolicyPaaSDeveloper, PolicyResourceVersion: 1,
		RequestID: "request-bind-developer",
	})
	if err != nil || binding.Target.ID != string(created.ID) || binding.PolicyID != iamv1.SystemPolicyPaaSDeveloper {
		t.Fatalf("bind organization user: binding=%#v err=%v", binding, err)
	}
	if repository.transaction.attachmentSession != login.Session.ID {
		t.Fatal("attachment creation did not forward the authenticated bearer session")
	}
	developerLogin, err := service.Login(context.Background(), iamv1.LoginRequest{
		LoginName: "developer@organization-example",
		Password:  coreSecret(t, "Initial-Developer-Password-84!"),
		RequestID: "request-login-developer",
	})
	if err != nil {
		t.Fatalf("log in organization user: %v", err)
	}
	if !developerLogin.MustChangePassword {
		t.Fatal("initial organization user login did not require a password change")
	}
	request.RequestID = "request-developer-before-password"
	request.CorrelationID = request.RequestID
	decision, err = service.Authorize(context.Background(), paasCredential, developerLogin.Credential, request)
	if err != nil || decision.Allowed {
		t.Fatalf("initial developer decision=%#v err=%v, want deny", decision, err)
	}
	developerPassword, err := service.ChangePassword(
		context.Background(),
		developerLogin.Credential,
		iamv1.ChangePasswordRequest{
			CurrentPassword: coreSecret(t, "Initial-Developer-Password-84!"),
			NewPassword:     coreSecret(t, "Changed-Developer-Password-95!"),
			RequestID:       "request-developer-password-change",
		},
	)
	if err != nil || developerPassword.BootstrapFileRetirable {
		t.Fatalf("change organization user password: response=%#v err=%v", developerPassword, err)
	}
	request.RequestID = "request-developer-allowed"
	request.CorrelationID = request.RequestID
	decision, err = service.Authorize(context.Background(), paasCredential, developerLogin.Credential, request)
	if err != nil || !decision.Allowed || decision.Subject == nil || decision.Subject.ID != string(created.ID) {
		t.Fatalf("developer decision=%#v err=%v, want allowed", decision, err)
	}
	revokedBinding, err := service.RevokePolicyAttachment(
		context.Background(),
		login.Credential,
		binding.ID,
		iamv1.RevokePolicyAttachmentRequest{ResourceVersion: 1, RequestID: "request-revoke-developer-binding"},
	)
	if err != nil || revokedBinding.ID != string(binding.ID) || revokedBinding.ResourceVersion != 2 {
		t.Fatalf("revoke developer binding: revocation=%#v err=%v", revokedBinding, err)
	}
	if repository.transaction.revocationSession != login.Session.ID {
		t.Fatal("attachment revocation did not forward the authenticated bearer session")
	}
	request.RequestID = "request-developer-after-binding-revoke"
	request.CorrelationID = request.RequestID
	decision, err = service.Authorize(context.Background(), paasCredential, developerLogin.Credential, request)
	if err != nil || decision.Allowed {
		t.Fatalf("revoked-role decision=%#v err=%v, want deny", decision, err)
	}
	revokedSession, err := service.RevokeSession(
		context.Background(),
		login.Credential,
		developerLogin.Session.ID,
		iamv1.RevokeSessionRequest{RequestID: "request-revoke-developer-session"},
	)
	if err != nil || revokedSession.ID != string(developerLogin.Session.ID) {
		t.Fatalf("revoke developer session: revocation=%#v err=%v", revokedSession, err)
	}
	request.RequestID = "request-developer-after-session-revoke"
	request.CorrelationID = request.RequestID
	if _, err := service.Authorize(context.Background(), paasCredential, developerLogin.Credential, request); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked developer session error=%v, want unauthenticated", err)
	}
	if _, err := service.ResolveAuthorizationSubject(
		context.Background(), paasCredential, developerLogin.Credential,
		iamv1.ResolveAuthorizationSubjectRequest{Profile: request.Profile},
	); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked developer session resolved subject: %v", err)
	}
	verifierRevocation, err := service.RevokePolicyAttachment(
		context.Background(),
		login.Credential,
		"bootstrap-verifier-binding",
		iamv1.RevokePolicyAttachmentRequest{ResourceVersion: 1, RequestID: "request-revoke-verifier-binding"},
	)
	if !errors.Is(err, ErrForbidden) || verifierRevocation.ID != "" {
		t.Fatalf("revoke installation verifier binding: revocation=%#v err=%v", verifierRevocation, err)
	}
	// Online user attachment management cannot revoke the sealed service probe.
	// Independently revoke the fixture to retain current service-authority coverage.
	probe := repository.transaction.attachments["bootstrap-verifier-binding"]
	probe.ResourceVersion++
	probe.UpdatedAt = repository.transaction.now
	probe.RevokedAt = &probe.UpdatedAt
	repository.transaction.attachments[probe.ID] = probe
	verificationRequest.RequestID = "request-installation-after-role-revoke"
	verificationRequest.CorrelationID = verificationRequest.RequestID
	verificationDecision, err = service.VerifyInstallation(
		context.Background(), verifierCredential, verificationRequest,
	)
	if err != nil || verificationDecision.Allowed {
		t.Fatalf("revoked installation verifier decision=%#v err=%v", verificationDecision, err)
	}
	logout, err := service.Logout(
		context.Background(), login.Credential, iamv1.LogoutRequest{RequestID: "request-admin-logout"},
	)
	if err != nil || logout.RevokedAt != repository.transaction.now {
		t.Fatalf("logout administrator: response=%#v err=%v", logout, err)
	}
	expectedDecisions := map[string]bool{
		"request-bind-developer": true, "request-revoke-developer-binding": true,
		"request-developer-before-password": false, "request-developer-allowed": true,
		"request-developer-after-binding-revoke": false,
	}
	for _, mutation := range repository.transaction.authorizations {
		if _, current := iamv1.LookupActionDefinition(mutation.Decision.Action); !current {
			t.Fatal("management wrote a retired action")
		}
		if allowed, expected := expectedDecisions[mutation.Decision.RequestID]; expected {
			if mutation.Decision.Allowed != allowed {
				t.Fatalf("unexpected authority for %s", mutation.Decision.RequestID)
			}
			delete(expectedDecisions, mutation.Decision.RequestID)
		}
		if mutation.AuditEvent.IAMDecisionID != auditv1.DecisionID(mutation.Decision.ID) ||
			mutation.AuditEvent.Target.ID != string(mutation.Decision.ID) ||
			mutation.AuditEvent.TenantID != "organization-example" {
			t.Fatalf("authorization Audit fact differs from decision: %#v", mutation)
		}
	}
	if len(expectedDecisions) != 0 {
		t.Fatalf("management path lost decisions: %v", expectedDecisions)
	}
	readiness, err := service.Readiness(context.Background())
	if !errors.Is(err, ErrUnavailable) || readiness.State == iamv1.ReadinessReady {
		t.Fatal("local authority without AccessKey custody advertised network readiness")
	}
}

func TestIAMLegacyBootstrapCanOnlyReplayAnExactReadyReceipt(t *testing.T) {
	transaction := newCoreTransaction()
	repository := &coreRepository{transaction: transaction}
	service, err := NewAuthority(repository, Config{})
	if err != nil {
		t.Fatalf("create IAM authority: %v", err)
	}
	current := coreBootstrap(t)
	legacy := current
	legacy.Services = append(
		[]iamv1.BootstrapServiceCredential(nil),
		current.Services[:1]...,
	)
	legacy.Services = append(legacy.Services, current.Services[2:]...)
	digest, err := iamv1.BootstrapDigest(legacy)
	if err != nil {
		t.Fatalf("digest legacy bootstrap: %v", err)
	}
	if _, err := service.Bootstrap(context.Background(), legacy); !errors.Is(err, ErrConflict) {
		t.Fatalf("uninitialized legacy bootstrap error=%v, want conflict", err)
	}
	if transaction.contentDigest != "" {
		t.Fatal("legacy bootstrap seeded an uninitialized authority")
	}
	appliedAt := transaction.now
	transaction.status = iamv1.BootstrapStatus{
		APIVersion: iamv1.APIVersion, Kind: "BootstrapStatus", State: iamv1.BootstrapReady,
		InstallationID: legacy.InstallationID, AccountID: legacy.Organization.ID,
		ContentDigest: digest, AppliedAt: &appliedAt,
	}
	transaction.contentDigest = digest
	replayed, err := service.Bootstrap(context.Background(), legacy)
	if err != nil || replayed != transaction.status {
		t.Fatalf("replay legacy bootstrap: status=%#v err=%v", replayed, err)
	}

	changed := legacy
	changed.Services = append([]iamv1.BootstrapServiceCredential(nil), legacy.Services...)
	changed.Services[1].Credential = coreSecret(t, "mx1.ChangedLegacyCredential0000000000000000001")
	if _, err := service.Bootstrap(context.Background(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed legacy bootstrap error=%v, want conflict", err)
	}
	wrongOrganization := legacy
	wrongOrganization.Organization.ID = "organization-other"
	if _, err := service.Bootstrap(context.Background(), wrongOrganization); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-organization legacy bootstrap error=%v, want conflict", err)
	}
}

func (repository *coreRepository) WaitForInbox(_ context.Context, observed InboxObservation) error {
	return repository.waitInbox(observed)
}

func (tx *coreTransaction) PersonalInbox(_ context.Context, a iamv1.AccountID, p iamv1.PrincipalID, s iamv1.SessionID, q InboxRequest) (iamv1.PersonalNotificationList, error) {
	return tx.inbox(a, p, s, q), nil
}

type coreRepository struct {
	waitInbox        func(InboxObservation) error
	transaction      *coreTransaction
	inTransaction    bool
	afterTransaction func(error) error
}

func (repository *coreRepository) WithinTransaction(
	ctx context.Context,
	callback func(context.Context, Transaction) error,
) error {
	return repository.run(ctx, callback)
}

func (repository *coreRepository) WithinLocalCredentialRecoveryTransaction(
	ctx context.Context,
	callback func(context.Context, Transaction) error,
) error {
	return repository.run(ctx, callback)
}

func (repository *coreRepository) run(
	ctx context.Context,
	callback func(context.Context, Transaction) error,
) error {
	repository.inTransaction = true
	err := callback(ctx, repository.transaction)
	repository.inTransaction = false
	if repository.afterTransaction != nil {
		return repository.afterTransaction(err)
	}
	return err
}

func TestRecoveryCodeMatchUsesCompleteOriginalBatchAndScope(t *testing.T) {
	issuer := authority.NewCredentialIssuer(nil)
	attempt := TOTPAttempt{AccountID: "account-one", UserID: "user-one", Purpose: "RECOVERY_CODE"}
	material := RecoveryCodeVerification{InstallationID: "installation-one", BatchID: "batch-one", Codes: make([]RecoveryCodeCandidate, 10)}
	secrets := make([]iamv1.Secret, 10)
	for i := range material.Codes {
		id := fmt.Sprintf("code-%02d", i)
		code, err := issuer.IssueMFARecoveryCode()
		if err != nil {
			t.Fatal(err)
		}
		digest, err := authority.DigestMFARecoveryCode(authority.MFARecoveryCodeScope{InstallationID: material.InstallationID, AccountID: attempt.AccountID, UserID: attempt.UserID, BatchID: material.BatchID, CodeID: id}, code)
		if err != nil {
			t.Fatal(err)
		}
		secrets[i], material.Codes[i] = code, RecoveryCodeCandidate{ID: id, VerificationDigest: digest}
	}
	for i, secret := range secrets {
		matched, ok, err := matchRecoveryCode(attempt, material, secret)
		if err != nil || !ok || matched.ID != material.Codes[i].ID {
			t.Fatal("original scoped code not found", err)
		}
	}
	material.Codes[0].Consumed = true
	if _, ok, err := matchRecoveryCode(attempt, material, secrets[0]); err != nil || ok {
		t.Fatal("consumed code matched", err)
	}
	malformed, _ := iamv1.NewSecret("not-a-recovery-code")
	if _, ok, err := matchRecoveryCode(attempt, material, malformed); err != nil || ok {
		t.Fatal("malformed candidate matched", err)
	}
	for _, alter := range []func(*TOTPAttempt, *RecoveryCodeVerification){
		func(a *TOTPAttempt, _ *RecoveryCodeVerification) { a.AccountID = "account-other" },
		func(a *TOTPAttempt, _ *RecoveryCodeVerification) { a.UserID = "user-other" },
		func(_ *TOTPAttempt, m *RecoveryCodeVerification) { m.InstallationID = "installation-other" },
		func(_ *TOTPAttempt, m *RecoveryCodeVerification) { m.BatchID = "batch-other" },
	} {
		a, m := attempt, material
		alter(&a, &m)
		if _, ok, err := matchRecoveryCode(a, m, secrets[9]); err != nil || ok {
			t.Fatal("another scope matched a recovery code", err)
		}
	}
	for _, alter := range []func(*RecoveryCodeVerification){
		func(m *RecoveryCodeVerification) { m.Codes = m.Codes[:9] },
		func(m *RecoveryCodeVerification) { m.Codes[9].ID = m.Codes[1].ID },
		func(m *RecoveryCodeVerification) { m.Codes[9].VerificationDigest = "invalid" },
	} {
		m := material
		m.Codes = append([]RecoveryCodeCandidate(nil), material.Codes...)
		alter(&m)
		if _, ok, err := matchRecoveryCode(attempt, m, secrets[1]); !errors.Is(err, ErrUnavailable) || ok {
			t.Fatal("incomplete or corrupt tail accepted an early match", err)
		}
	}
}

type coreTransaction struct {
	inbox func(iamv1.AccountID, iamv1.PrincipalID, iamv1.SessionID, InboxRequest) iamv1.PersonalNotificationList
	Transaction
	passwordRequirements          iamv1.PasswordRequirements
	passwordRequirementsError     error
	passwordRequirementsReads     int
	passwordRequirementsSession   iamv1.Session
	passwordRequirementsChallenge AuthenticationChallengeCredential
	loginChallenge                iamv1.AuthenticationChallenge
	enrollmentInspection          EnrollmentChallengeInspection
	loginAuthenticationState      *LoginAuthenticationState
	passwordResetRequirement      *PasswordResetRequirement
	passwordResetReason           iamv1.PasswordResetReason
	enrollmentReads               int
	challengeCredential           AuthenticationChallengeCredential
	challengeLookupDigest         string
	now                           time.Time
	status                        iamv1.BootstrapStatus
	contentDigest                 string
	organization                  iamv1.Organization
	principal                     iamv1.Principal
	services                      map[string]ServiceCredential
	sessions                      map[string]SessionCredential
	roleSessions                  map[string]RoleSessionCredential
	roleExitCredentials           map[string]RoleSessionExitCredential
	roleExitEvents                []auditv1.Event
	authorizations                []AuthorizationMutation
	passwords                     map[iamv1.PrincipalID]authority.PasswordHash
	passwordHistories             map[iamv1.PrincipalID][]authority.PasswordHash
	passwordAttempts              map[iamv1.PrincipalID]PasswordAttempt
	attemptSequence               uint64
	rejectedAttempts              []string
	users                         map[iamv1.PrincipalID]iamv1.Principal
	attachments                   map[iamv1.PolicyAttachmentID]iamv1.PolicyAttachment
	securityReportSnapshot        SecurityReportSnapshot
	securityReports               map[iamv1.SecurityReportID]iamv1.AccountSecurityReport
	securityReportCSVs            map[iamv1.SecurityReportID][]byte
	securityReportRequests        map[string]struct {
		Digest   string
		Metadata iamv1.AccountSecurityReportMetadata
	}
	securityReportCreations []SecurityReportCreation
	securityReportDownloads []SecurityReportDownload
	accessAnalyzers         map[iamv1.AccessAnalyzerID]iamv1.AccessAnalyzer
	accessAnalyzerRequests  map[string]struct {
		Digest   string
		Analyzer iamv1.AccessAnalyzer
	}
	accessAnalyzerCreations    []AccessAnalyzerCreation
	accessAnalyzerMutations    []AccessAnalyzerMutation
	accessDispositionMutations []AccessDispositionMutation
	accessFindings             map[iamv1.AccessFindingID]iamv1.AccessFinding
	accessFindingMutations     []AccessFindingMutation
	accessFindingRequests      map[string]struct {
		Digest  string
		Finding iamv1.AccessFinding
	}
	attachmentSession                iamv1.SessionID
	revocationSession                iamv1.SessionID
	sessionRevocation                *SessionRevocationMutation
	otherSessionRevocation           *OtherSessionRevocationMutation
	otherSessionResult               iamv1.RevokeOtherSessionsResponse
	otherSessionError                error
	ownSessionItems                  *[]iamv1.Session
	sessionActivity                  *iamv1.SessionActivity
	sessionActivityError             error
	sessionTouches                   []iamv1.Session
	localRecoveryInspection          iamv1.LocalCredentialRecoveryInspection
	localRecoveryResult              iamv1.LocalCredentialRecoveryResult
	localRecoveryMutation            *LocalCredentialRecoveryMutation
	localRecoveryMaterial            PasswordReplacementMaterial
	localRecoveryPrepared            iamv1.LocalCredentialRecoveryInspection
	onLocalRecoveryPrepare           func()
	profileErr                       error
	currentProfiles                  []iamv1.AuthorizationProfile
	accessKeyCustody                 *AccessKeyCustody
	accessKeyCustodyErr              error
	totpCustody                      *TOTPCustody
	totpCustodyErr                   error
	stepUpForVerification            iamv1.StepUp
	stepUpStartResult                iamv1.StepUp
	emailKeyset                      *authority.EmailVerificationKeyset
	replacementStart                 func(TOTPReplacementStart) (TOTPEnrollmentStartResult, error)
	removalEffect                    func(AuthenticatorRemovalMutation) (iamv1.RemoveTOTPResponse, error)
	replacementCalls                 int
	totpReservations                 []TOTPAttempt
	denyTOTPReservation              bool
	totpAttemptReads                 int
	settingsLockError                error
	settingsMutationCalled           bool
	passwordResetRead                func(AccountRead, iamv1.PrincipalID, uint64) (PasswordReplacementMaterial, error)
	passwordResetCompletionRead      func(AccountRead, iamv1.PrincipalID, string, uint64) (iamv1.UserPasswordResetCompletion, error)
	userManagementCompletionRead     func(AccountRead, iamv1.PrincipalID, iamv1.UserManagementOperation, string, uint64) (iamv1.UserManagementCompletion, error)
	accountLifecycleCompletionRead   func(AccountRead, iamv1.AccountID, iamv1.AccountLifecycleOperation, string, uint64) (iamv1.AccountLifecycleCompletion, error)
	userCreationSettings             func(AccountRead) (iamv1.AccountPasswordSettings, uint64, error)
	passwordTargetSettings           func(AccountRead, iamv1.Action, string) (iamv1.AccountPasswordSettings, error)
	userCreationMutation             *UserMutation
	userChange                       func(UserChange) (iamv1.User, error)
	rootPasswordRead                 func(AccountRead, iamv1.AccountID, uint64) (iamv1.RootIdentity, PasswordReplacementMaterial, error)
	rootCredentialRecovery           func(RootCredentialRecovery) (iamv1.Account, error)
	workloadRoleBindingSourcesLocked bool
	workloadRoleBindingCreation      *WorkloadRoleBindingCreation
	workloadRoleBindingRevocation    *WorkloadRoleBindingRevocation
	workloadRoleCommandRead          *WorkloadRoleCommandRead
	workloadRoleCommandResults       iamv1.WorkloadRoleCommandResultList
	workloadRoleCommandError         error
	serviceLinkedRoleAccess          *iamv1.ServiceLinkedRoleAccess
	serviceLinkedRoleListRead        *AccountRead
	serviceLinkedRoleRead            *ServiceLinkedRoleRead
	serviceRoleTemplates             []iamv1.ServiceRoleTemplate
	serviceRoleTemplateListRead      *AccountRead
	serviceRoleAssumptionRead        *ServiceRoleAssumptionRead
	serviceRoleSessionIssuance       *ServiceRoleSessionIssuance
	serviceRoleSessionReceipts       map[string]ServiceRoleSessionReceipt
}

func (transaction *coreTransaction) LockWorkloadRoleBindingSources(_ context.Context, accountID iamv1.AccountID,
	actor iamv1.PrincipalID, session iamv1.SessionID, lookupDigest string, purpose iamv1.ServicePurpose,
) error {
	if accountID != transaction.organization.ID || actor != transaction.principal.ID || session == "" ||
		transaction.sessions == nil || lookupDigest == "" || transaction.services[lookupDigest].Identity.Purpose != purpose {
		return ErrForbidden
	}
	transaction.workloadRoleBindingSourcesLocked = true
	return nil
}

func (transaction *coreTransaction) CreateWorkloadRoleBinding(_ context.Context, mutation WorkloadRoleBindingCreation) (iamv1.ServiceLinkedRoleAccess, error) {
	transaction.workloadRoleBindingCreation = &mutation
	serviceIdentity := transaction.services[mutation.ServiceLookupDigest].Identity
	result := iamv1.ServiceLinkedRoleAccess{APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRoleAccess",
		Relation: iamv1.ServiceLinkedRole{APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRole", Role: mutation.Role,
			Template: mutation.Template.Reference(), ServicePrincipal: iamv1.ServicePrincipalReference{
				InstallationID: serviceIdentity.InstallationID, PrincipalID: serviceIdentity.PrincipalID, Purpose: serviceIdentity.Purpose,
			}, PermissionCeiling: mutation.Template.Spec.PolicyVersion},
		Bindings: []iamv1.WorkloadRoleBinding{mutation.Binding}}
	transaction.serviceLinkedRoleAccess = &result
	return result, nil
}

func (transaction *coreTransaction) PrepareWorkloadRoleBindingRevocation(_ context.Context, accountID iamv1.AccountID,
	bindingID iamv1.WorkloadRoleBindingID, lookupDigest string, purpose iamv1.ServicePurpose,
) (iamv1.ServiceLinkedRoleAccess, error) {
	if transaction.serviceLinkedRoleAccess == nil || accountID != transaction.organization.ID || lookupDigest == "" {
		return iamv1.ServiceLinkedRoleAccess{}, ErrForbidden
	}
	serviceIdentity := transaction.services[lookupDigest].Identity
	relation := transaction.serviceLinkedRoleAccess.Relation
	if serviceIdentity.Purpose != purpose || relation.ServicePrincipal != (iamv1.ServicePrincipalReference{
		InstallationID: serviceIdentity.InstallationID, PrincipalID: serviceIdentity.PrincipalID, Purpose: purpose,
	}) {
		return iamv1.ServiceLinkedRoleAccess{}, ErrForbidden
	}
	for _, binding := range transaction.serviceLinkedRoleAccess.Bindings {
		if binding.ID == bindingID {
			return iamv1.ServiceLinkedRoleAccess{APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRoleAccess",
				Relation: relation, Bindings: []iamv1.WorkloadRoleBinding{binding}}, nil
		}
	}
	return iamv1.ServiceLinkedRoleAccess{}, ErrForbidden
}

func (transaction *coreTransaction) RevokeWorkloadRoleBinding(_ context.Context, mutation WorkloadRoleBindingRevocation) (iamv1.WorkloadRoleBinding, error) {
	transaction.workloadRoleBindingRevocation = &mutation
	if transaction.serviceLinkedRoleAccess == nil || mutation.AccountID != transaction.organization.ID ||
		mutation.ActorPrincipalID != transaction.principal.ID ||
		!transaction.hasAuthorizationDecision(mutation.WorkloadDecisionID, iamv1.ActionManagedServiceInstallationRoleUnbind, mutation.Request.Authorization.Resource) ||
		!transaction.hasAuthorizationDecision(mutation.BindingRevokeDecisionID, iamv1.ActionIAMWorkloadRoleBindingRevoke,
			iamv1.ResourceReference{Kind: iamv1.ResourceWorkloadRoleBinding, ID: string(mutation.BindingID)}) ||
		!transaction.hasAuthorizationDecision(mutation.RolePassDecisionID, iamv1.ActionIAMRolePass,
			iamv1.ResourceReference{Kind: iamv1.ResourceRole, ID: string(transaction.serviceLinkedRoleAccess.Relation.Role.ID)}) {
		return iamv1.WorkloadRoleBinding{}, ErrForbidden
	}
	for index, binding := range transaction.serviceLinkedRoleAccess.Bindings {
		if binding.ID != mutation.BindingID {
			continue
		}
		if binding.Status == iamv1.WorkloadRoleBindingActive {
			if binding.ResourceVersion != mutation.Request.ResourceVersion || binding.Workload != mutation.Request.Authorization.Resource {
				return iamv1.WorkloadRoleBinding{}, ErrConflict
			}
			revokedAt := transaction.now
			binding.Status, binding.ResourceVersion, binding.UpdatedAt, binding.RevokedAt =
				iamv1.WorkloadRoleBindingRevoked, binding.ResourceVersion+1, revokedAt, &revokedAt
			transaction.serviceLinkedRoleAccess.Bindings[index] = binding
		}
		return transaction.serviceLinkedRoleAccess.Bindings[index], nil
	}
	return iamv1.WorkloadRoleBinding{}, ErrForbidden
}

func (transaction *coreTransaction) ListWorkloadRoleCommandResults(
	_ context.Context,
	read WorkloadRoleCommandRead,
) (iamv1.WorkloadRoleCommandResultList, error) {
	transaction.workloadRoleCommandRead = &read
	return transaction.workloadRoleCommandResults, transaction.workloadRoleCommandError
}

func serviceRoleSessionReceiptKey(principal iamv1.PrincipalID, requestID string) string {
	return string(principal) + "\x00" + requestID
}

func (transaction *coreTransaction) ReadServiceRoleAssumption(_ context.Context, read ServiceRoleAssumptionRead) (ServiceRoleAssumption, error) {
	transaction.serviceRoleAssumptionRead = &read
	service, found := transaction.services[read.ServiceLookupDigest]
	if !found || service.Identity != read.Identity || transaction.serviceLinkedRoleAccess == nil ||
		transaction.serviceLinkedRoleAccess.Relation.ServicePrincipal != (iamv1.ServicePrincipalReference{
			InstallationID: read.Identity.InstallationID, PrincipalID: read.Identity.PrincipalID, Purpose: read.Identity.Purpose,
		}) {
		return ServiceRoleAssumption{}, ErrForbidden
	}
	var binding iamv1.WorkloadRoleBinding
	for _, candidate := range transaction.serviceLinkedRoleAccess.Bindings {
		if candidate.ID == read.BindingID {
			binding = candidate
			break
		}
	}
	if binding.ID == "" || binding.Status != iamv1.WorkloadRoleBindingActive {
		return ServiceRoleAssumption{}, ErrForbidden
	}
	templates, err := authority.BuiltInServiceRoleTemplates()
	if err != nil {
		return ServiceRoleAssumption{}, ErrUnavailable
	}
	var template iamv1.ServiceRoleTemplate
	for _, candidate := range templates {
		if candidate.Reference() == transaction.serviceLinkedRoleAccess.Relation.Template {
			template = candidate
			break
		}
	}
	if template.ID == "" {
		return ServiceRoleAssumption{}, ErrUnavailable
	}
	result := ServiceRoleAssumption{Relation: transaction.serviceLinkedRoleAccess.Relation, Binding: binding,
		Template: template, SecurityGeneration: 1}
	if receipt, exists := transaction.serviceRoleSessionReceipts[serviceRoleSessionReceiptKey(read.Identity.PrincipalID, read.RequestID)]; exists {
		copy := receipt
		result.Existing = &copy
	}
	return result, nil
}

func (transaction *coreTransaction) IssueServiceRoleSession(_ context.Context, mutation ServiceRoleSessionIssuance) (iamv1.RoleSession, error) {
	transaction.serviceRoleSessionIssuance = &mutation
	assumption, err := transaction.ReadServiceRoleAssumption(context.Background(), mutation.ServiceRoleAssumptionRead)
	if err != nil {
		return iamv1.RoleSession{}, err
	}
	if assumption.Existing != nil || assumption.Binding.ResourceVersion != mutation.ExpectedBindingVersion ||
		assumption.SecurityGeneration != mutation.ExpectedSecurityGeneration || mutation.Session.AccountID != assumption.Binding.AccountID ||
		mutation.Session.RoleID != assumption.Binding.RoleID || mutation.Session.SourceServicePrincipalID != mutation.Identity.PrincipalID ||
		mutation.Request.BindingID != mutation.BindingID || mutation.Request.RequestID != mutation.RequestID ||
		mutation.Session.SourceUserID != "" || mutation.LookupDigest == "" || mutation.VerificationDigest == "" ||
		mutation.DurationSeconds > assumption.Template.Spec.MaxSessionDurationSeconds ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil ||
		mutation.AuditEvent.Actor != (auditv1.ActorReference{Type: auditv1.ActorServiceAccount, ID: auditv1.ActorID(mutation.Identity.PrincipalID)}) ||
		mutation.AuditEvent.Target.ID != string(mutation.Session.ID) || mutation.AuditEvent.TenantID != auditv1.TenantID(mutation.Session.AccountID) {
		return iamv1.RoleSession{}, ErrForbidden
	}
	transaction.serviceRoleSessionReceipts[serviceRoleSessionReceiptKey(mutation.Identity.PrincipalID, mutation.RequestID)] = ServiceRoleSessionReceipt{
		Session: mutation.Session, BindingID: mutation.BindingID, RequestDigest: mutation.RequestDigest,
	}
	return mutation.Session, nil
}

func (transaction *coreTransaction) ReadServiceRoleSessionByRequest(_ context.Context, read ServiceRoleSessionRead) (iamv1.RoleSession, bool, error) {
	service, found := transaction.services[read.ServiceLookupDigest]
	if !found || service.Identity != read.Identity {
		return iamv1.RoleSession{}, false, ErrForbidden
	}
	receipt, found := transaction.serviceRoleSessionReceipts[serviceRoleSessionReceiptKey(read.Identity.PrincipalID, read.RequestID)]
	return receipt.Session, found, nil
}

func (transaction *coreTransaction) ListServiceLinkedRoles(_ context.Context, read AccountRead) (iamv1.ServiceLinkedRoleList, error) {
	transaction.serviceLinkedRoleListRead = &read
	if transaction.serviceLinkedRoleAccess == nil || read.AccountID != transaction.organization.ID ||
		read.ActorPrincipalID != transaction.principal.ID || !transaction.hasAuthorizationDecision(read.DecisionID,
		iamv1.ActionIAMServiceLinkedRoleList, iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: string(read.AccountID)}) {
		return iamv1.ServiceLinkedRoleList{}, ErrForbidden
	}
	access := *transaction.serviceLinkedRoleAccess
	if read.After != "" && string(access.Relation.Role.ID) <= read.After {
		return iamv1.ServiceLinkedRoleList{APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRoleList", AccountID: read.AccountID,
			Items: []iamv1.ServiceLinkedRoleListing{}}, nil
	}
	active := uint64(0)
	for _, binding := range access.Bindings {
		if binding.Status == iamv1.WorkloadRoleBindingActive {
			active++
		}
	}
	return iamv1.ServiceLinkedRoleList{APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRoleList", AccountID: read.AccountID,
		Items: []iamv1.ServiceLinkedRoleListing{{Relation: access.Relation, BindingCount: uint64(len(access.Bindings)), ActiveBindingCount: active}}}, nil
}

func (transaction *coreTransaction) ActiveWorkloadRoleBinding(_ context.Context, read ServiceLinkedRoleRead, q iamv1.ResolveWorkloadRoleBindingRequest) (*iamv1.WorkloadRoleBinding, error) {
	if read.AccountID != transaction.organization.ID || read.ActorPrincipalID != transaction.principal.ID || !transaction.hasAuthorizationDecision(read.DecisionID, iamv1.ActionIAMServiceLinkedRoleRead, iamv1.ResourceReference{Kind: iamv1.ResourceRole, ID: string(read.RoleID)}) {
		return nil, ErrForbidden
	}
	if transaction.serviceLinkedRoleAccess != nil {
		for _, b := range transaction.serviceLinkedRoleAccess.Bindings {
			if b.RoleID == read.RoleID && b.AccountID == read.AccountID && b.Workload == q.Workload && b.Template == q.Template && b.Status == iamv1.WorkloadRoleBindingActive {
				return &b, nil
			}
		}
	}
	return nil, nil
}

func (transaction *coreTransaction) ReadServiceLinkedRole(_ context.Context, read ServiceLinkedRoleRead) (iamv1.ServiceLinkedRoleAccess, error) {
	transaction.serviceLinkedRoleRead = &read
	if transaction.serviceLinkedRoleAccess == nil || read.AccountID != transaction.organization.ID ||
		read.ActorPrincipalID != transaction.principal.ID || read.RoleID != transaction.serviceLinkedRoleAccess.Relation.Role.ID ||
		!transaction.hasAuthorizationDecision(read.DecisionID, iamv1.ActionIAMServiceLinkedRoleRead,
			iamv1.ResourceReference{Kind: iamv1.ResourceRole, ID: string(read.RoleID)}) {
		return iamv1.ServiceLinkedRoleAccess{}, ErrForbidden
	}
	result := *transaction.serviceLinkedRoleAccess
	result.Bindings = slices.Clone(result.Bindings)
	if read.After != "" {
		result.Bindings = slices.DeleteFunc(result.Bindings, func(binding iamv1.WorkloadRoleBinding) bool {
			return string(binding.ID) <= read.After
		})
	}
	return result, nil
}

func (transaction *coreTransaction) hasAuthorizationDecision(id iamv1.DecisionID, action iamv1.Action, resource iamv1.ResourceReference) bool {
	for _, mutation := range transaction.authorizations {
		if mutation.Decision.ID == id && mutation.Decision.Allowed && mutation.Decision.Action == action && mutation.Decision.Resource == resource {
			return true
		}
	}
	return false
}

func (transaction *coreTransaction) ReadPasswordTargetSettings(_ context.Context, read AccountRead, action iamv1.Action, id string) (iamv1.AccountPasswordSettings, error) {
	return transaction.passwordTargetSettings(read, action, id)
}

func (transaction *coreTransaction) ReadUserCreationPasswordSettings(_ context.Context, read AccountRead) (iamv1.AccountPasswordSettings, uint64, error) {
	if read.AccountID != transaction.organization.ID || read.ActorPrincipalID != transaction.principal.ID || read.DecisionID == "" {
		return iamv1.AccountPasswordSettings{}, 0, ErrForbidden
	}
	if transaction.userCreationSettings != nil {
		return transaction.userCreationSettings(read)
	}
	return authority.DefaultPasswordSettings(), 1, nil
}

func (transaction *coreTransaction) ReadPasswordReset(_ context.Context, read AccountRead, user iamv1.PrincipalID, version uint64) (PasswordReplacementMaterial, error) {
	return transaction.passwordResetRead(read, user, version)
}

func (transaction *coreTransaction) ReadUserPasswordResetCompletion(_ context.Context, read AccountRead, user iamv1.PrincipalID, request string, version uint64) (iamv1.UserPasswordResetCompletion, error) {
	return transaction.passwordResetCompletionRead(read, user, request, version)
}

func (transaction *coreTransaction) ReadUserManagementCompletion(_ context.Context, read AccountRead, user iamv1.PrincipalID,
	operation iamv1.UserManagementOperation, request string, version uint64) (iamv1.UserManagementCompletion, error) {
	if transaction.userManagementCompletionRead == nil {
		return iamv1.UserManagementCompletion{}, ErrUnavailable
	}
	return transaction.userManagementCompletionRead(read, user, operation, request, version)
}

func (transaction *coreTransaction) ReadAccountLifecycleCompletion(_ context.Context, read AccountRead, account iamv1.AccountID,
	operation iamv1.AccountLifecycleOperation, request string, version uint64) (iamv1.AccountLifecycleCompletion, error) {
	if transaction.accountLifecycleCompletionRead == nil {
		return iamv1.AccountLifecycleCompletion{}, ErrUnavailable
	}
	return transaction.accountLifecycleCompletionRead(read, account, operation, request, version)
}

func (transaction *coreTransaction) ChangeUser(_ context.Context, mutation UserChange) (iamv1.User, error) {
	return transaction.userChange(mutation)
}

func (transaction *coreTransaction) ReadRootPasswordRecovery(_ context.Context, read AccountRead, account iamv1.AccountID, version uint64) (iamv1.RootIdentity, PasswordReplacementMaterial, error) {
	return transaction.rootPasswordRead(read, account, version)
}

func (transaction *coreTransaction) RecoverRootCredentials(_ context.Context, mutation RootCredentialRecovery) (iamv1.Account, error) {
	return transaction.rootCredentialRecovery(mutation)
}

func (transaction *coreTransaction) LockAccountSecuritySettings(_ context.Context, caller iamv1.Session) error {
	if caller.AccountID != transaction.organization.ID || caller.PrincipalID != transaction.principal.ID {
		return ErrUnauthenticated
	}
	return transaction.settingsLockError
}

func (transaction *coreTransaction) UpdateAccountSecuritySettings(context.Context, SecuritySettingsMutation) (iamv1.UpdateAccountSecuritySettingsResponse, error) {
	transaction.settingsMutationCalled = true
	return iamv1.UpdateAccountSecuritySettingsResponse{}, ErrUnavailable
}

func (transaction *coreTransaction) ReadSecurityReportSnapshot(_ context.Context, read AccountRead) (SecurityReportSnapshot, error) {
	if read.AccountID != transaction.organization.ID || read.ActorPrincipalID != transaction.principal.ID ||
		read.ActorSessionID == "" || read.DecisionID == "" {
		return SecurityReportSnapshot{}, ErrForbidden
	}
	return transaction.securityReportSnapshot, nil
}

func (transaction *coreTransaction) ReadSecurityReportByRequest(_ context.Context, read AccountRead, requestID, digest string) (iamv1.AccountSecurityReportMetadata, bool, error) {
	if read.AccountID != transaction.organization.ID || read.ActorPrincipalID != transaction.principal.ID ||
		read.ActorSessionID == "" || read.DecisionID == "" {
		return iamv1.AccountSecurityReportMetadata{}, false, ErrForbidden
	}
	completed, found := transaction.securityReportRequests[requestID]
	if !found {
		return iamv1.AccountSecurityReportMetadata{}, false, nil
	}
	if completed.Digest != digest {
		return iamv1.AccountSecurityReportMetadata{}, false, ErrConflict
	}
	return completed.Metadata, true, nil
}

func (transaction *coreTransaction) CreateSecurityReport(_ context.Context, mutation SecurityReportCreation) (iamv1.CreateAccountSecurityReportResponse, error) {
	transaction.securityReportCreations = append(transaction.securityReportCreations, mutation)
	transaction.securityReports[mutation.Report.Metadata.ID] = mutation.Report
	transaction.securityReportCSVs[mutation.Report.Metadata.ID] = append([]byte(nil), mutation.CSV...)
	transaction.securityReportRequests[mutation.RequestID] = struct {
		Digest   string
		Metadata iamv1.AccountSecurityReportMetadata
	}{mutation.RequestDigest, mutation.Report.Metadata}
	return iamv1.CreateAccountSecurityReportResponse{Outcome: "APPLIED", Metadata: mutation.Report.Metadata}, nil
}

func (transaction *coreTransaction) ReadSecurityReport(_ context.Context, read AccountRead, id iamv1.SecurityReportID) (iamv1.AccountSecurityReport, error) {
	if read.ActorSessionID == "" || read.DecisionID == "" {
		return iamv1.AccountSecurityReport{}, ErrForbidden
	}
	report, found := transaction.securityReports[id]
	if !found {
		return iamv1.AccountSecurityReport{}, ErrSecurityReportNotFound
	}
	return report, nil
}

func (transaction *coreTransaction) DownloadSecurityReport(_ context.Context, mutation SecurityReportDownload) (SecurityReportDownloadResult, error) {
	transaction.securityReportDownloads = append(transaction.securityReportDownloads, mutation)
	report, found := transaction.securityReports[mutation.ReportID]
	if !found {
		return SecurityReportDownloadResult{}, ErrSecurityReportNotFound
	}
	return SecurityReportDownloadResult{Metadata: report.Metadata, CSV: append([]byte(nil), transaction.securityReportCSVs[mutation.ReportID]...)}, nil
}

func (transaction *coreTransaction) CreateAccessAnalyzer(_ context.Context, mutation AccessAnalyzerCreation) (iamv1.AccessAnalyzer, error) {
	key := "create:" + mutation.RequestID
	if previous, found := transaction.accessAnalyzerRequests[key]; found {
		if previous.Digest != mutation.RequestDigest {
			return iamv1.AccessAnalyzer{}, ErrConflict
		}
		return previous.Analyzer, nil
	}
	for _, analyzer := range transaction.accessAnalyzers {
		if analyzer.AccountID == mutation.AccountID && analyzer.Type == mutation.Analyzer.Type {
			return iamv1.AccessAnalyzer{}, ErrConflict
		}
	}
	transaction.accessAnalyzerCreations = append(transaction.accessAnalyzerCreations, mutation)
	transaction.accessAnalyzers[mutation.Analyzer.ID] = mutation.Analyzer
	transaction.accessAnalyzerRequests[key] = struct {
		Digest   string
		Analyzer iamv1.AccessAnalyzer
	}{mutation.RequestDigest, mutation.Analyzer}
	return mutation.Analyzer, nil
}

func (transaction *coreTransaction) ListAccessAnalyzers(_ context.Context, read AccountRead) (iamv1.AccessAnalyzerList, error) {
	result := iamv1.AccessAnalyzerList{APIVersion: iamv1.APIVersion, Kind: "AccessAnalyzerList", AccountID: read.AccountID, Items: []iamv1.AccessAnalyzer{}}
	for _, analyzer := range transaction.accessAnalyzers {
		if analyzer.AccountID == read.AccountID && string(analyzer.ID) > read.After {
			result.Items = append(result.Items, analyzer)
		}
	}
	slices.SortFunc(result.Items, func(left, right iamv1.AccessAnalyzer) int { return strings.Compare(string(left.ID), string(right.ID)) })
	return result, nil
}

func (transaction *coreTransaction) ReadAccessAnalyzer(_ context.Context, read AccessAnalyzerRead) (iamv1.AccessAnalyzer, error) {
	analyzer, found := transaction.accessAnalyzers[read.AnalyzerID]
	if !found || analyzer.AccountID != read.AccountID {
		return iamv1.AccessAnalyzer{}, ErrAccessAnalyzerNotFound
	}
	return analyzer, nil
}

func (transaction *coreTransaction) UpdateAccessAnalyzer(_ context.Context, mutation AccessAnalyzerMutation) (iamv1.AccessAnalyzer, error) {
	key := "update:" + mutation.RequestID
	if previous, found := transaction.accessAnalyzerRequests[key]; found {
		if previous.Digest != mutation.RequestDigest {
			return iamv1.AccessAnalyzer{}, ErrConflict
		}
		return previous.Analyzer, nil
	}
	analyzer, err := transaction.ReadAccessAnalyzer(context.Background(), mutation.AccessAnalyzerRead)
	if err != nil {
		return iamv1.AccessAnalyzer{}, err
	}
	if analyzer.ResourceVersion != mutation.Request.ResourceVersion {
		return iamv1.AccessAnalyzer{}, ErrConflict
	}
	analyzer.Status = mutation.Request.Status
	analyzer.UnusedAccessAgeDays = mutation.Request.UnusedAccessAgeDays
	analyzer.ResourceVersion++
	analyzer.UpdatedAt = transaction.now
	transaction.accessAnalyzerMutations = append(transaction.accessAnalyzerMutations, mutation)
	transaction.accessAnalyzers[analyzer.ID] = analyzer
	transaction.accessAnalyzerRequests[key] = struct {
		Digest   string
		Analyzer iamv1.AccessAnalyzer
	}{mutation.RequestDigest, analyzer}
	return analyzer, nil
}

func (transaction *coreTransaction) SetAccessDisposition(_ context.Context, mutation AccessDispositionMutation) (iamv1.AccessAnalyzer, error) {
	key := "disposition:" + mutation.RequestID
	if previous, found := transaction.accessAnalyzerRequests[key]; found {
		if previous.Digest != mutation.RequestDigest {
			return iamv1.AccessAnalyzer{}, ErrConflict
		}
		return previous.Analyzer, nil
	}
	analyzer, err := transaction.ReadAccessAnalyzer(context.Background(), mutation.AccessAnalyzerRead)
	if err != nil {
		return iamv1.AccessAnalyzer{}, err
	}
	if analyzer.ResourceVersion != mutation.Request.ResourceVersion {
		return iamv1.AccessAnalyzer{}, ErrConflict
	}
	analyzer.Disposition = mutation.Request.Disposition
	analyzer.ResourceVersion++
	analyzer.UpdatedAt = transaction.now
	transaction.accessDispositionMutations = append(transaction.accessDispositionMutations, mutation)
	transaction.accessAnalyzers[analyzer.ID] = analyzer
	transaction.accessAnalyzerRequests[key] = struct {
		Digest   string
		Analyzer iamv1.AccessAnalyzer
	}{mutation.RequestDigest, analyzer}
	return analyzer, nil
}

func (transaction *coreTransaction) ReadAccessFindingDirectoryRevision(_ context.Context, read AccessFindingRead) (authority.AccessFindingDirectoryRevision, error) {
	analyzer, err := transaction.ReadAccessAnalyzer(context.Background(), read.AccessAnalyzerRead())
	if err != nil {
		return authority.AccessFindingDirectoryRevision{}, err
	}
	return authority.AccessFindingDirectoryRevision{AnalyzerResourceVersion: analyzer.ResourceVersion, RecoveryEpoch: 0}, nil
}

func (transaction *coreTransaction) ListAccessFindings(_ context.Context, read AccessFindingRead) (iamv1.AccessFindingList, error) {
	analyzer, err := transaction.ReadAccessAnalyzer(context.Background(), read.AccessAnalyzerRead())
	if err != nil {
		return iamv1.AccessFindingList{}, err
	}
	if filter, err := iamv1.NormalizeAccessFindingFilter(read.Filter); err != nil || filter != read.Filter {
		return iamv1.AccessFindingList{}, ErrInvalidArgument
	}
	from, through := analyzer.CreatedAt, transaction.now
	coverage := make([]iamv1.AccessObservationCoverage, 0, 6)
	for index, source := range iamv1.AccessObservationCoverageSources() {
		entry := iamv1.AccessObservationCoverage{Source: source}
		if index < 4 {
			entry.State, entry.Reason = iamv1.AccessObservationInsufficientCoverage, iamv1.AccessObservationSourceNotReady
			entry.ObservedFrom, entry.ObservedThrough = &from, &through
		} else {
			entry.State, entry.Reason = iamv1.AccessObservationNotIncluded, iamv1.AccessObservationSourceNotImplemented
		}
		coverage = append(coverage, entry)
	}
	return iamv1.AccessFindingList{APIVersion: iamv1.APIVersion, Kind: "AccessFindingList", AccountID: read.AccountID,
		AnalyzerID: analyzer.ID, ObservedAt: transaction.now, Coverage: coverage, Items: []iamv1.AccessFinding{}}, nil
}

func (transaction *coreTransaction) ReadAccessFinding(_ context.Context, read AccessFindingRead) (iamv1.AccessFinding, error) {
	finding, found := transaction.accessFindings[read.FindingID]
	if !found || finding.AccountID != read.AccountID || finding.AnalyzerID != read.AnalyzerID {
		return iamv1.AccessFinding{}, ErrAccessFindingNotFound
	}
	return finding, nil
}

func (transaction *coreTransaction) SetAccessFindingArchived(_ context.Context, mutation AccessFindingMutation) (iamv1.AccessFinding, error) {
	action := "unarchive:"
	status, required := iamv1.AccessFindingActive, iamv1.AccessFindingArchived
	if mutation.Archived {
		action, status, required = "archive:", iamv1.AccessFindingArchived, iamv1.AccessFindingActive
	}
	key := action + mutation.RequestID
	if previous, found := transaction.accessFindingRequests[key]; found {
		if previous.Digest != mutation.RequestDigest {
			return iamv1.AccessFinding{}, ErrConflict
		}
		return previous.Finding, nil
	}
	finding, err := transaction.ReadAccessFinding(context.Background(), mutation.AccessFindingRead)
	if err != nil {
		return iamv1.AccessFinding{}, err
	}
	if finding.ResourceVersion != mutation.ExpectedVersion || finding.Status != required {
		return iamv1.AccessFinding{}, ErrConflict
	}
	finding.Status, finding.ResourceVersion, finding.UpdatedAt = status, finding.ResourceVersion+1, transaction.now
	transaction.accessFindings[finding.ID] = finding
	transaction.accessFindingMutations = append(transaction.accessFindingMutations, mutation)
	transaction.accessFindingRequests[key] = struct {
		Digest  string
		Finding iamv1.AccessFinding
	}{mutation.RequestDigest, finding}
	return finding, nil
}

func (tx *coreTransaction) CreateLoginChallenge(context.Context, LoginChallengeCreation) (iamv1.AuthenticationChallenge, error) {
	return tx.loginChallenge, nil
}

func (tx *coreTransaction) RequirePasswordReset(_ context.Context, mutation PasswordResetRequirement) (iamv1.PasswordResetReason, error) {
	tx.passwordResetRequirement = &mutation
	return tx.passwordResetReason, nil
}

func (tx *coreTransaction) ReadPasswordRequirements(_ context.Context, session iamv1.Session) (iamv1.PasswordRequirements, error) {
	tx.passwordRequirementsReads++
	tx.passwordRequirementsSession = session
	return tx.passwordRequirements, tx.passwordRequirementsError
}

func (tx *coreTransaction) ReadChallengePasswordRequirements(_ context.Context, identity AuthenticationChallengeCredential) (iamv1.PasswordRequirements, error) {
	tx.passwordRequirementsReads++
	tx.passwordRequirementsChallenge = identity
	return tx.passwordRequirements, tx.passwordRequirementsError
}

func (tx *coreTransaction) LookupAuthenticationChallenge(_ context.Context, digest string) (AuthenticationChallengeCredential, bool, error) {
	return tx.challengeCredential, digest == tx.challengeLookupDigest, nil
}

func (transaction *coreTransaction) ReadStepUpForVerification(_ context.Context, caller iamv1.Session, id string) (iamv1.StepUp, error) {
	if id != transaction.stepUpForVerification.ID || caller.PrincipalID != transaction.principal.ID {
		return iamv1.StepUp{}, ErrStepUpNotFound
	}
	return transaction.stepUpForVerification, nil
}

func (transaction *coreTransaction) StartStepUp(_ context.Context, mutation StepUpStart) (iamv1.StepUp, error) {
	if mutation.Session.PrincipalID != transaction.principal.ID || mutation.Request.RequestID != transaction.stepUpStartResult.RequestID {
		return iamv1.StepUp{}, ErrUnavailable
	}
	return transaction.stepUpStartResult, nil
}

func (transaction *coreTransaction) ReadStepUpByRequest(context.Context, iamv1.Session, string) (iamv1.StepUp, error) {
	return transaction.stepUpStartResult, nil
}

func (transaction *coreTransaction) StartTOTPReplacement(_ context.Context, mutation TOTPReplacementStart) (TOTPEnrollmentStartResult, error) {
	transaction.replacementCalls++
	if transaction.replacementStart == nil {
		return TOTPEnrollmentStartResult{}, ErrUnavailable
	}
	return transaction.replacementStart(mutation)
}

func (transaction *coreTransaction) RemoveTOTP(_ context.Context, mutation AuthenticatorRemovalMutation) (iamv1.RemoveTOTPResponse, error) {
	return transaction.removalEffect(mutation)
}

func (transaction *coreTransaction) ReserveTOTPAttempt(_ context.Context, attempt TOTPAttempt) (TOTPAttempt, bool, error) {
	transaction.totpReservations = append(transaction.totpReservations, attempt)
	attempt.Sequence = uint64(len(transaction.totpReservations))
	return attempt, !transaction.denyTOTPReservation, nil
}

func (transaction *coreTransaction) ReadTOTPAttempt(context.Context, TOTPAttempt) (TOTPVerification, error) {
	transaction.totpAttemptReads++
	return TOTPVerification{}, ErrUnavailable
}

func (transaction *coreTransaction) ReadLoginAuthenticationState(context.Context, iamv1.AccountID, iamv1.PrincipalID) (LoginAuthenticationState, error) {
	if transaction.loginAuthenticationState != nil {
		return *transaction.loginAuthenticationState, nil
	}
	return LoginAuthenticationState{State: "NEVER_BOUND", Revision: 1, PasswordExpiryMode: iamv1.PasswordExpiryChange}, nil
}

func (*coreTransaction) ReadAuthenticatorState(context.Context, iamv1.Session) (iamv1.AuthenticatorState, error) {
	return iamv1.AuthenticatorState{}, ErrUnavailable
}
func (tx *coreTransaction) ReadEnrollmentChallenge(context.Context, AuthenticationChallengeCredential) (EnrollmentChallengeInspection, error) {
	tx.enrollmentReads++
	return tx.enrollmentInspection, nil
}
func (*coreTransaction) StartTOTPEnrollment(context.Context, TOTPEnrollmentStart) (TOTPEnrollmentStartResult, error) {
	return TOTPEnrollmentStartResult{}, ErrUnavailable
}
func (*coreTransaction) ReadTOTPEnrollment(context.Context, iamv1.Session, string) (iamv1.TOTPEnrollment, error) {
	return iamv1.TOTPEnrollment{}, ErrUnavailable
}
func (*coreTransaction) ReadTOTPEnrollmentByRequest(context.Context, iamv1.Session, string) (iamv1.TOTPEnrollment, error) {
	return iamv1.TOTPEnrollment{}, ErrUnavailable
}
func (*coreTransaction) CancelTOTPEnrollment(context.Context, iamv1.Session, string) (iamv1.TOTPEnrollment, error) {
	return iamv1.TOTPEnrollment{}, ErrUnavailable
}
func (*coreTransaction) ConfirmTOTPEnrollment(context.Context, TOTPBindingConfirmation) (iamv1.TOTPEnrollment, error) {
	return iamv1.TOTPEnrollment{}, ErrUnavailable
}

func (transaction *coreTransaction) RegisterTOTPKeyset(_ context.Context, value TOTPKeysetRegistration) error {
	transaction.totpCustody = &TOTPCustody{Keyset: value}
	return transaction.totpCustodyErr
}

func (transaction *coreTransaction) ReadTOTPCustody(context.Context) (TOTPCustody, error) {
	if transaction.totpCustodyErr != nil {
		return TOTPCustody{}, transaction.totpCustodyErr
	}
	if transaction.totpCustody != nil {
		return *transaction.totpCustody, nil
	}
	keyring := coreTOTPKeyring()
	wrapping, err := newTOTPRegistration(&keyring)
	if err != nil {
		return TOTPCustody{}, err
	}
	return TOTPCustody{Keyset: *wrapping}, nil
}

func (transaction *coreTransaction) RevokeOtherSessions(_ context.Context, mutation OtherSessionRevocationMutation) (iamv1.RevokeOtherSessionsResponse, error) {
	transaction.otherSessionRevocation = &mutation
	return transaction.otherSessionResult, transaction.otherSessionError
}

func (transaction *coreTransaction) ReadEmailVerificationKeyset(context.Context) (*authority.EmailVerificationKeyset, error) {
	return transaction.emailKeyset, nil
}

func (transaction *coreTransaction) ReadAccessKeyCustody(context.Context) (AccessKeyCustody, error) {
	if transaction.accessKeyCustodyErr != nil {
		return AccessKeyCustody{}, transaction.accessKeyCustodyErr
	}
	if transaction.accessKeyCustody == nil {
		return AccessKeyCustody{}, ErrUnavailable
	}
	return *transaction.accessKeyCustody, nil
}

func TestIAMReadinessRequiresCompleteMatchingAccessKeyCustody(t *testing.T) {
	tx := newCoreTransaction()
	tx.status.State = iamv1.BootstrapReady
	document := iamv1.AccessKeyWrappingKeyring{APIVersion: iamv1.APIVersion, Kind: "AccessKeyWrappingKeyring", Purpose: iamv1.AccessKeyWrappingPurpose,
		Scope:               iamv1.AccessKeyWrappingScope{InstallationID: "custody-install", BootstrapDigest: "sha256:" + strings.Repeat("a", 64)},
		ActiveWrappingKeyID: "custody-key", Keys: []iamv1.AccessKeyWrappingKey{{WrappingKeyID: "custody-key", FormatVersion: 1,
			KeyMaterial: coreSecret(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x57}, 32)))}}}
	commitment, err := iamv1.AccessKeyWrappingKeyCommitment(document, document.ActiveWrappingKeyID)
	if err != nil {
		t.Fatal(err)
	}
	service, err := newCoreAuthority(&coreRepository{transaction: tx}, Config{AccessKeyWrapping: &document})
	if err != nil {
		t.Fatal(err)
	}
	// Constructor must own material and scope; callers cannot replace its KEK.
	document.Scope.InstallationID = "changed-install"
	document.Keys[0].KeyMaterial = coreSecret(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x58}, 32)))
	if service.config.AccessKeyWrapping != nil || !bytes.Equal(service.accessKeys.material, bytes.Repeat([]byte{0x57}, 32)) {
		t.Fatal("authority retained mutable wrapping configuration")
	}
	for _, variant := range []string{"empty", "matching", "missing-file", "missing-registry", "installation", "bootstrap", "key-id", "commitment", "extra-history", "unavailable", "uninitialized"} {
		t.Run(variant, func(t *testing.T) {
			var custody AccessKeyCustody
			if err := json.Unmarshal([]byte(`{"installationId":"custody-install","bootstrapDigest":"sha256:`+strings.Repeat("a", 64)+`","keys":[{"wrappingKeyId":"custody-key","materialCommitment":"`+commitment+`"}]}`), &custody); err != nil {
				t.Fatal(err)
			}
			tx.accessKeyCustody, tx.accessKeyCustodyErr, tx.status.State = &custody, nil, iamv1.BootstrapReady
			current := service
			switch variant {
			case "empty":
				custody.Keys = custody.Keys[:0]
			case "missing-file":
				var err error
				current, err = newCoreAuthority(&coreRepository{transaction: tx}, Config{})
				if err != nil {
					t.Fatal(err)
				}
			case "missing-registry":
				custody.Keys = nil
			case "installation":
				custody.InstallationID = "other-install"
			case "bootstrap":
				custody.BootstrapDigest = "sha256:" + strings.Repeat("b", 64)
			case "key-id":
				custody.Keys[0].WrappingKeyID = "other-key"
			case "commitment":
				custody.Keys[0].MaterialCommitment = "sha256:" + strings.Repeat("b", 64)
			case "extra-history":
				custody.Keys = append(custody.Keys, custody.Keys[0])
			case "unavailable":
				tx.accessKeyCustodyErr = ErrUnavailable
			case "uninitialized":
				tx.status.State, tx.accessKeyCustody = iamv1.BootstrapUninitialized, nil
			}
			readiness, err := current.Readiness(t.Context())
			if variant == "empty" || variant == "matching" {
				if err != nil || readiness.State != iamv1.ReadinessReady || readiness.CheckedAt != tx.now || readiness.SchemaVersion != SchemaVersion {
					t.Fatal("valid process custody rejected", err)
				}
			} else if variant == "uninitialized" {
				if err != nil || readiness.State != iamv1.ReadinessNotReady || readiness.SchemaVersion != SchemaVersion {
					t.Fatal("uninitialized schema cannot be checked before bootstrap", err)
				}
			} else if !errors.Is(err, ErrUnavailable) || readiness.State == iamv1.ReadinessReady {
				t.Fatal("incomplete process custody advertised ready")
			}
		})
	}
}

func (transaction *coreTransaction) LookupRoleSession(_ context.Context, digest string) (RoleSessionCredential, bool, error) {
	value, found := transaction.roleSessions[digest]
	return value, found, nil
}

func (transaction *coreTransaction) LookupRoleSessionForExit(_ context.Context, digest string) (RoleSessionExitCredential, bool, error) {
	value, found := transaction.roleExitCredentials[digest]
	return value, found, nil
}

func (transaction *coreTransaction) ExitRoleSession(_ context.Context, digest string, event auditv1.Event) (iamv1.RoleSession, error) {
	transaction.roleExitEvents = append(transaction.roleExitEvents, event)
	result := transaction.roleExitCredentials[digest].Session
	result.Status, result.RevokedAt = iamv1.SessionRevoked, &transaction.now
	return result, nil
}

func (transaction *coreTransaction) InspectLocalCredentialRecovery(_ context.Context, scope iamv1.LocalCredentialRecoveryScope, query *iamv1.LocalCredentialRecoveryReceiptQuery) (iamv1.LocalCredentialRecoveryInspection, error) {
	if transaction.localRecoveryInspection.State == "" && query != nil {
		return iamv1.LocalCredentialRecoveryInspection{APIVersion: iamv1.APIVersion, Kind: "LocalCredentialRecoveryInspection",
			Scope: scope, State: "NOT_FOUND", CommandID: query.CommandID, InputCommitment: query.InputCommitment}, nil
	}
	return transaction.localRecoveryInspection, nil
}

func (transaction *coreTransaction) PrepareLocalCredentialRecovery(ctx context.Context, scope iamv1.LocalCredentialRecoveryScope, _ iamv1.LocalCredentialRecoveryExpected, query iamv1.LocalCredentialRecoveryReceiptQuery) (iamv1.LocalCredentialRecoveryInspection, PasswordReplacementMaterial, error) {
	if transaction.onLocalRecoveryPrepare != nil {
		transaction.onLocalRecoveryPrepare()
	}
	if transaction.localRecoveryPrepared.State != "" {
		return transaction.localRecoveryPrepared, PasswordReplacementMaterial{}, nil
	}
	inspection, err := transaction.InspectLocalCredentialRecovery(ctx, scope, &query)
	return inspection, transaction.localRecoveryMaterial, err
}

func (transaction *coreTransaction) RecoverLocalCredentials(_ context.Context, mutation LocalCredentialRecoveryMutation) (iamv1.LocalCredentialRecoveryResult, error) {
	transaction.localRecoveryMutation = &mutation
	return transaction.localRecoveryResult, nil
}

func newCoreTransaction() *coreTransaction {
	return &coreTransaction{
		now:                time.Date(2026, 8, 26, 8, 9, 10, 123000, time.UTC),
		services:           make(map[string]ServiceCredential),
		sessions:           make(map[string]SessionCredential),
		passwords:          make(map[iamv1.PrincipalID]authority.PasswordHash),
		users:              make(map[iamv1.PrincipalID]iamv1.Principal),
		attachments:        make(map[iamv1.PolicyAttachmentID]iamv1.PolicyAttachment),
		securityReports:    make(map[iamv1.SecurityReportID]iamv1.AccountSecurityReport),
		securityReportCSVs: make(map[iamv1.SecurityReportID][]byte),
		accessAnalyzers:    make(map[iamv1.AccessAnalyzerID]iamv1.AccessAnalyzer),
		accessFindings:     make(map[iamv1.AccessFindingID]iamv1.AccessFinding),
		accessAnalyzerRequests: make(map[string]struct {
			Digest   string
			Analyzer iamv1.AccessAnalyzer
		}),
		accessFindingRequests: make(map[string]struct {
			Digest  string
			Finding iamv1.AccessFinding
		}),
		securityReportRequests: make(map[string]struct {
			Digest   string
			Metadata iamv1.AccountSecurityReportMetadata
		}),
		serviceRoleSessionReceipts: make(map[string]ServiceRoleSessionReceipt),
	}
}

func (transaction *coreTransaction) TransactionTime(context.Context) (time.Time, error) {
	return transaction.now, nil
}

func (transaction *coreTransaction) ReadAccount(_ context.Context, account iamv1.AccountID, _ iamv1.PrincipalID) (iamv1.Account, error) {
	organization := transaction.organization
	if organization.ID != account {
		return iamv1.Account{}, ErrUnavailable
	}
	return iamv1.Account{APIVersion: iamv1.APIVersion, Kind: "Account", ID: account,
		DisplayName: organization.DisplayName, Status: organization.Status,
		RootIdentity:    iamv1.RootIdentity{PrincipalID: transaction.principal.ID, LoginName: transaction.principal.LoginName},
		ResourceVersion: organization.ResourceVersion, CreatedAt: organization.CreatedAt, UpdatedAt: organization.UpdatedAt}, nil
}

func (transaction *coreTransaction) BootstrapStatus(context.Context) (iamv1.BootstrapStatus, error) {
	if transaction.status.State == "" {
		return iamv1.BootstrapStatus{
			APIVersion: iamv1.APIVersion,
			Kind:       "BootstrapStatus",
			State:      iamv1.BootstrapUninitialized,
		}, nil
	}
	return transaction.status, nil
}

func (transaction *coreTransaction) ApplyBootstrap(
	_ context.Context,
	mutation BootstrapMutation,
) (authority.BootstrapOutcome, error) {
	if transaction.contentDigest != "" {
		if transaction.contentDigest != mutation.ContentDigest {
			return "", ErrConflict
		}
		return authority.BootstrapEqualReplay, nil
	}
	transaction.contentDigest = mutation.ContentDigest
	appliedAt := transaction.now
	transaction.status = iamv1.BootstrapStatus{
		APIVersion:     iamv1.APIVersion,
		Kind:           "BootstrapStatus",
		State:          iamv1.BootstrapReady,
		InstallationID: mutation.InstallationID,
		AccountID:      mutation.Organization.ID,
		ContentDigest:  mutation.ContentDigest,
		AppliedAt:      &appliedAt,
	}
	transaction.organization = iamv1.Organization{
		APIVersion:      iamv1.APIVersion,
		Kind:            "Organization",
		ID:              mutation.Organization.ID,
		DisplayName:     mutation.Organization.DisplayName,
		Status:          iamv1.AccountActive,
		ResourceVersion: 1,
		CreatedAt:       transaction.now,
		UpdatedAt:       transaction.now,
	}
	transaction.principal = iamv1.Principal{
		APIVersion:         iamv1.APIVersion,
		Kind:               "Principal",
		ID:                 mutation.Administrator.ID,
		AccountID:          mutation.Organization.ID,
		Type:               iamv1.PrincipalUser,
		LoginName:          mutation.Administrator.LoginName,
		DisplayName:        mutation.Administrator.DisplayName,
		Status:             iamv1.PrincipalActive,
		MustChangePassword: true,
		ResourceVersion:    1,
		CreatedAt:          transaction.now,
		UpdatedAt:          transaction.now,
	}
	transaction.passwords[mutation.Administrator.ID] = mutation.Administrator.PasswordHash
	transaction.users[mutation.Administrator.ID] = transaction.principal
	transaction.attachments["bootstrap-admin-binding"] = transaction.bootstrapPolicyAttachment("bootstrap-admin-binding", mutation.Administrator.ID, iamv1.SystemPolicyAccountAdministrator, iamv1.PolicyTargetUser)
	transaction.attachments["bootstrap-platform-operator-binding"] = transaction.bootstrapPolicyAttachment("bootstrap-platform-operator-binding", mutation.Administrator.ID, iamv1.SystemPolicyPlatformOperator, iamv1.PolicyTargetUser)
	for _, service := range mutation.Services {
		transaction.services[service.LookupDigest] = ServiceCredential{
			Identity: iamv1.ServiceIdentity{
				APIVersion:     iamv1.APIVersion,
				Kind:           "ServiceIdentity",
				InstallationID: mutation.InstallationID,
				AccountID:      mutation.Organization.ID,
				PrincipalID:    service.PrincipalID,
				Purpose:        service.Purpose,
			},
			VerificationDigest: service.VerificationDigest,
		}
		if service.Purpose == iamv1.ServiceInstallationVerifier {
			transaction.attachments["bootstrap-verifier-binding"] = transaction.bootstrapPolicyAttachment("bootstrap-verifier-binding", service.PrincipalID, iamv1.SystemPolicyInstallationVerifier, iamv1.PolicyTargetService)
		}
	}
	return authority.BootstrapApply, nil
}

func (transaction *coreTransaction) ReservePasswordAttempt(_ context.Context, request PasswordAttemptRequest) (PasswordAttempt, bool, error) {
	var selected iamv1.Principal
	if request.LoginName != "" {
		localName, suffix, qualified := strings.Cut(request.LoginName, "@")
		for principalID, principal := range transaction.users {
			primary := principalID == transaction.principal.ID
			if principal.LoginName == localName && qualified != primary && (!qualified || suffix == string(principal.AccountID)) {
				selected = principal
			}
		}
	} else if request.AccountID == transaction.organization.ID {
		for _, binding := range transaction.sessions {
			if binding.Subject.Session.ID == request.SessionID && binding.Subject.Principal.ID == request.UserID &&
				binding.Subject.Session.Status == iamv1.SessionActive && transaction.now.Before(binding.Subject.Session.ExpiresAt) {
				selected = transaction.users[request.UserID]
			}
		}
	}
	if selected.ID == "" || selected.Status != iamv1.PrincipalActive || transaction.organization.Status != iamv1.AccountActive {
		return PasswordAttempt{}, false, nil
	}
	if transaction.passwordAttempts == nil {
		transaction.passwordAttempts = make(map[iamv1.PrincipalID]PasswordAttempt)
	}
	transaction.attemptSequence++
	attempt := PasswordAttempt{ID: request.ID, Sequence: transaction.attemptSequence, AccountID: selected.AccountID, PrincipalID: selected.ID,
		SessionID: request.SessionID, PasswordHash: transaction.passwords[selected.ID], CredentialGeneration: 1,
		Purpose: request.Purpose, IntentDigest: request.IntentDigest,
		MustChangePassword: selected.MustChangePassword, ExpiresAt: transaction.now.Add(30 * time.Second)}
	if request.Purpose == PasswordAttemptChange {
		attempt.PasswordHistory = append([]authority.PasswordHash{}, transaction.passwordHistories[selected.ID]...)
		attempt.HistoryDigest = transaction.passwordHistoryCommitment(selected.ID)
		attempt.PasswordSettings = authority.DefaultPasswordSettings()
		attempt.SettingsVersion = 1
	}
	transaction.passwordAttempts[selected.ID] = attempt
	return attempt, true, nil
}

// The fake models an opaque changing head, not PostgreSQL's private encoding.
// Real history validity, scope and final CAS are tested through the SQL owner.
func (transaction *coreTransaction) passwordHistoryCommitment(user iamv1.PrincipalID) string {
	material := append([]authority.PasswordHash{transaction.passwords[user]}, transaction.passwordHistories[user]...)
	encoded, _ := json.Marshal(material)
	defer clear(encoded)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(encoded))
}

func (transaction *coreTransaction) RejectPasswordAttempt(_ context.Context, attempt PasswordAttempt) error {
	transaction.rejectedAttempts = append(transaction.rejectedAttempts, attempt.ID)
	if current := transaction.passwordAttempts[attempt.PrincipalID]; current.ID == attempt.ID && current.Sequence == attempt.Sequence {
		delete(transaction.passwordAttempts, attempt.PrincipalID)
	}
	return nil
}

func (transaction *coreTransaction) IssueSession(
	_ context.Context,
	mutation SessionMutation,
) (iamv1.Session, error) {
	principal, found := transaction.users[mutation.Session.PrincipalID]
	if !found {
		return iamv1.Session{}, ErrUnauthenticated
	}
	attempt := transaction.passwordAttempts[principal.ID]
	if attempt.ID != mutation.AttemptID || attempt.Sequence != mutation.AttemptSequence || attempt.SessionID != "" ||
		transaction.passwords[principal.ID] != attempt.PasswordHash || !transaction.now.Before(attempt.ExpiresAt) {
		return iamv1.Session{}, ErrUnauthenticated
	}
	delete(transaction.passwordAttempts, principal.ID)
	transaction.sessions[mutation.LookupDigest] = SessionCredential{
		Subject: authority.SubjectContext{
			Organization: transaction.organization,
			Principal:    principal,
			Session:      mutation.Session,
			Policies:     transaction.attachedPolicies(principal.ID),
		},
		VerificationDigest:   mutation.VerificationDigest,
		CredentialGeneration: 1,
	}
	return mutation.Session, nil
}

func (transaction *coreTransaction) LookupSession(
	_ context.Context,
	lookupDigest string,
) (SessionCredential, bool, error) {
	binding, found := transaction.sessions[lookupDigest]
	if !found {
		return SessionCredential{}, false, nil
	}
	if binding.Subject.Session.Status != iamv1.SessionActive {
		return SessionCredential{}, false, nil
	}
	principal, found := transaction.users[binding.Subject.Principal.ID]
	if !found {
		return SessionCredential{}, false, nil
	}
	binding.Subject.Principal = principal
	binding.Subject.Policies = transaction.attachedPolicies(principal.ID)
	binding.Subject.Boundary = &authority.ResolvedUserBoundary{State: "NONE", AccountID: principal.AccountID, UserID: principal.ID, UserResourceVersion: principal.ResourceVersion}
	return binding, true, nil
}

func (transaction *coreTransaction) ListOwnSessions(_ context.Context, read OwnSessionRead) ([]iamv1.Session, error) {
	if transaction.ownSessionItems != nil {
		return *transaction.ownSessionItems, nil
	}
	items := make([]iamv1.Session, 0)
	for _, binding := range transaction.sessions {
		item := binding.Subject.Session
		if item.AccountID == read.AccountID && item.PrincipalID == read.UserID && item.Status == iamv1.SessionActive &&
			transaction.now.Before(item.ExpiresAt) && string(item.ID) > read.After {
			items = append(items, item)
		}
	}
	slices.SortFunc(items, func(a, b iamv1.Session) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return items[:min(len(items), iamv1.DirectoryPageSize+1)], nil
}

func (transaction *coreTransaction) TouchSession(_ context.Context, session iamv1.Session) (iamv1.SessionActivity, error) {
	transaction.sessionTouches = append(transaction.sessionTouches, session)
	if transaction.sessionActivityError != nil {
		return iamv1.SessionActivity{}, transaction.sessionActivityError
	}
	if transaction.sessionActivity != nil {
		return *transaction.sessionActivity, nil
	}
	return iamv1.SessionActivity{APIVersion: iamv1.APIVersion, Kind: "SessionActivity", SessionID: session.ID,
		AccountID: session.AccountID, UserID: session.PrincipalID, LastActivityAt: transaction.now,
		IdleExpiresAt: transaction.now.Add(30 * time.Minute), AbsoluteExpiresAt: session.ExpiresAt}, nil
}

func (transaction *coreTransaction) LookupService(
	_ context.Context,
	lookupDigest string,
) (ServiceCredential, bool, error) {
	binding, found := transaction.services[lookupDigest]
	return binding, found, nil
}

func (transaction *coreTransaction) LookupServicePolicies(
	_ context.Context,
	organizationID iamv1.AccountID,
	principalID iamv1.PrincipalID,
) ([]authority.AttachedPolicy, error) {
	if organizationID != transaction.organization.ID {
		return nil, ErrUnavailable
	}
	return transaction.attachedPolicies(principalID), nil
}

func (transaction *coreTransaction) bootstrapPolicyAttachment(id iamv1.PolicyAttachmentID, principal iamv1.PrincipalID, policyID iamv1.PolicyID, kind iamv1.PolicyAttachmentTargetKind) iamv1.PolicyAttachment {
	version, err := authority.SystemPolicyVersion(policyID)
	if err != nil {
		panic(err)
	}
	attachment := iamv1.PolicyAttachment{APIVersion: iamv1.APIVersion, Kind: "PolicyAttachment", ID: id, AccountID: transaction.organization.ID,
		Target: iamv1.PolicyAttachmentTarget{Kind: kind, ID: string(principal)}, PolicyID: policyID, Scope: version.Document.Scope,
		ResourceVersion: 1, CreatedAt: transaction.now, UpdatedAt: transaction.now}
	if attachment.Scope != iamv1.AuthorityScopeTenant {
		attachment.InstallationID = transaction.status.InstallationID
	}
	return attachment
}

func (transaction *coreTransaction) attachedPolicies(principalID iamv1.PrincipalID) []authority.AttachedPolicy {
	result := make([]authority.AttachedPolicy, 0)
	for _, attachment := range transaction.attachments {
		if attachment.Target.ID != string(principalID) || attachment.RevokedAt != nil {
			continue
		}
		policy, found, err := transaction.LookupPolicy(context.Background(), attachment.AccountID, attachment.PolicyID)
		if err != nil || !found {
			panic("missing test policy")
		}
		version, err := authority.SystemPolicyVersion(attachment.PolicyID)
		if err != nil {
			panic(err)
		}
		result = append(result, authority.AttachedPolicy{Attachment: attachment, Policy: policy, Version: version, Profiles: iamv1.AllAuthorizationProfiles()})
	}
	// The real lookup returns a stable policy source order for CurrentIdentity.
	slices.SortFunc(result, func(a, b authority.AttachedPolicy) int {
		return strings.Compare(string(a.Attachment.ID), string(b.Attachment.ID))
	})
	return result
}

func (transaction *coreTransaction) RecordAuthorizations(ctx context.Context, mutations ...AuthorizationMutation) error {
	for _, mutation := range mutations {
		profile, found, err := transaction.LookupCurrentAuthorizationProfile(ctx, mutation.Request.Profile)
		if err != nil || !found || iamv1.CheckAuthorizationDecisionForProfileAndRequest(mutation.Decision, mutation.Request, profile) != nil {
			return ErrInvalidArgument
		}
	}
	transaction.authorizations = append(transaction.authorizations, mutations...)
	return nil
}

func (transaction *coreTransaction) ChangePassword(
	_ context.Context,
	mutation PasswordMutation,
) (iamv1.ChangePasswordResponse, error) {
	attempt := transaction.passwordAttempts[mutation.PrincipalID]
	if attempt.ID != mutation.AttemptID || attempt.Sequence != mutation.AttemptSequence || attempt.SessionID != mutation.SessionID ||
		!transaction.now.Before(attempt.ExpiresAt) {
		return iamv1.ChangePasswordResponse{}, ErrUnauthenticated
	}
	if transaction.passwords[mutation.PrincipalID] != mutation.ExpectedPasswordHash ||
		transaction.passwordHistoryCommitment(mutation.PrincipalID) != mutation.ExpectedHistoryDigest {
		return iamv1.ChangePasswordResponse{}, ErrUnauthenticated
	}
	delete(transaction.passwordAttempts, mutation.PrincipalID)
	if transaction.passwordHistories == nil {
		transaction.passwordHistories = make(map[iamv1.PrincipalID][]authority.PasswordHash)
	}
	history := append([]authority.PasswordHash{transaction.passwords[mutation.PrincipalID]}, transaction.passwordHistories[mutation.PrincipalID]...)
	transaction.passwordHistories[mutation.PrincipalID] = history[:min(24, len(history))]
	transaction.passwords[mutation.PrincipalID] = mutation.NewPasswordHash
	principal := transaction.users[mutation.PrincipalID]
	for lookup, binding := range transaction.sessions {
		if binding.Subject.Principal.ID == mutation.PrincipalID && binding.Subject.Session.ID != mutation.SessionID &&
			(principal.MustChangePassword || mutation.RevokeOtherSessions) && binding.Subject.Session.Status == iamv1.SessionActive {
			binding.Subject.Session.Status = iamv1.SessionRevoked
			now := transaction.now
			binding.Subject.Session.RevokedAt = &now
			transaction.sessions[lookup] = binding
		}
	}
	principal.MustChangePassword = false
	principal.ResourceVersion++
	principal.UpdatedAt = transaction.now
	transaction.users[mutation.PrincipalID] = principal
	if mutation.PrincipalID == transaction.principal.ID {
		transaction.principal = principal
	}
	return iamv1.ChangePasswordResponse{
		ChangedAt: transaction.now, BootstrapFileRetirable: mutation.PrincipalID == transaction.principal.ID,
	}, nil
}

func (transaction *coreTransaction) RevokeSession(
	_ context.Context,
	mutation SessionRevocationMutation,
) (iamv1.Revocation, bool, error) {
	transaction.sessionRevocation = &mutation
	for lookup, binding := range transaction.sessions {
		if binding.Subject.Session.ID != mutation.SessionID {
			continue
		}
		if binding.Subject.Session.Status == iamv1.SessionRevoked {
			return iamv1.Revocation{
				APIVersion: iamv1.APIVersion, Kind: "Revocation", ID: string(mutation.SessionID),
				ResourceVersion: 2, RevokedAt: *binding.Subject.Session.RevokedAt,
			}, false, nil
		}
		revokedAt := transaction.now
		binding.Subject.Session.Status = iamv1.SessionRevoked
		binding.Subject.Session.RevokedAt = &revokedAt
		transaction.sessions[lookup] = binding
		return iamv1.Revocation{
			APIVersion: iamv1.APIVersion, Kind: "Revocation", ID: string(mutation.SessionID),
			ResourceVersion: 2, RevokedAt: revokedAt,
		}, true, nil
	}
	return iamv1.Revocation{}, false, ErrForbidden
}

func (transaction *coreTransaction) CreateUser(
	_ context.Context,
	mutation UserMutation,
) (iamv1.User, error) {
	transaction.userCreationMutation = &mutation
	for _, existing := range transaction.users {
		if existing.LoginName == mutation.User.LoginName {
			return iamv1.User{}, ErrConflict
		}
	}
	transaction.users[mutation.User.ID] = iamv1.Principal{
		APIVersion: mutation.User.APIVersion, Kind: "Principal", ID: mutation.User.ID,
		AccountID: mutation.User.AccountID, Type: iamv1.PrincipalUser, LoginName: mutation.User.LoginName,
		DisplayName: mutation.User.DisplayName, Status: mutation.User.Status,
		MustChangePassword: mutation.User.MustChangePassword, ResourceVersion: mutation.User.ResourceVersion,
		CreatedAt: mutation.User.CreatedAt, UpdatedAt: mutation.User.UpdatedAt,
	}
	transaction.passwords[mutation.User.ID] = mutation.PasswordHash
	return mutation.User, nil
}

func (transaction *coreTransaction) LookupPolicy(_ context.Context, account iamv1.AccountID, id iamv1.PolicyID) (iamv1.Policy, bool, error) {
	version, err := authority.SystemPolicyVersion(id)
	if err != nil || account != transaction.organization.ID {
		return iamv1.Policy{}, false, nil
	}
	return iamv1.Policy{APIVersion: iamv1.APIVersion, Kind: "Policy", ID: id, Management: iamv1.PolicySystemManaged, DisplayName: string(id),
		Scope: version.Document.Scope, Status: iamv1.PolicyActive, DefaultVersionID: version.ID, ResourceVersion: 1,
		CreatedAt: transaction.organization.CreatedAt, UpdatedAt: transaction.organization.CreatedAt}, true, nil
}

func (transaction *coreTransaction) LookupPolicyAttachment(_ context.Context, account iamv1.AccountID, id iamv1.PolicyAttachmentID) (iamv1.PolicyAttachment, bool, error) {
	attachment, found := transaction.attachments[id]
	return attachment, found && attachment.AccountID == account, nil
}

func (*coreTransaction) LookupPolicyAttachmentChangeReference(_ context.Context, _ PolicyAttachmentChangeLookup) (PolicyAttachmentChangeReference, bool, error) {
	return PolicyAttachmentChangeReference{}, false, nil
}

func (*coreTransaction) ReadPolicyAttachmentChange(_ context.Context, _ PolicyAttachmentChangeRead) (iamv1.PolicyAttachmentChange, error) {
	return iamv1.PolicyAttachmentChange{}, ErrUnavailable
}

func (transaction *coreTransaction) CreatePolicyAttachment(_ context.Context, mutation PolicyAttachmentMutation) (iamv1.PolicyAttachment, error) {
	transaction.attachmentSession = mutation.ActorSessionID
	if _, found := transaction.users[iamv1.PrincipalID(mutation.Attachment.Target.ID)]; !found {
		return iamv1.PolicyAttachment{}, ErrForbidden
	}
	if mutation.PolicyResourceVersion != 1 {
		return iamv1.PolicyAttachment{}, ErrConflict
	}
	if existing, found := transaction.attachments[mutation.Attachment.ID]; found {
		if existing.RevokedAt != nil || existing.PolicyID != mutation.Attachment.PolicyID || existing.Target != mutation.Attachment.Target {
			return iamv1.PolicyAttachment{}, ErrConflict
		}
		return existing, nil
	}
	transaction.attachments[mutation.Attachment.ID] = mutation.Attachment
	return mutation.Attachment, nil
}

func (transaction *coreTransaction) RevokePolicyAttachment(_ context.Context, mutation PolicyAttachmentRevocationMutation) (iamv1.Revocation, bool, error) {
	transaction.revocationSession = mutation.ActorSessionID
	attachment, found := transaction.attachments[mutation.AttachmentID]
	if !found || attachment.AccountID != mutation.AccountID {
		return iamv1.Revocation{}, false, ErrForbidden
	}
	if attachment.ResourceVersion != mutation.ResourceVersion || attachment.RevokedAt != nil {
		return iamv1.Revocation{}, false, ErrConflict
	}
	attachment.ResourceVersion++
	attachment.UpdatedAt = transaction.now
	now := transaction.now
	attachment.RevokedAt = &now
	transaction.attachments[attachment.ID] = attachment
	return iamv1.Revocation{APIVersion: iamv1.APIVersion, Kind: "Revocation", ID: string(attachment.ID), ResourceVersion: attachment.ResourceVersion, RevokedAt: now}, true, nil
}

func (transaction *coreTransaction) Readiness(context.Context) (ReadinessSnapshot, error) {
	return ReadinessSnapshot{
		Ready:         transaction.status.State == iamv1.BootstrapReady,
		SchemaVersion: SchemaVersion,
		CheckedAt:     transaction.now,
	}, nil
}

func (transaction *coreTransaction) CheckCurrentAuthorizationProfiles(context.Context) error {
	return transaction.profileErr
}

func (transaction *coreTransaction) CurrentAuthorizationProfiles(context.Context) ([]iamv1.AuthorizationProfile, error) {
	if transaction.profileErr != nil {
		return nil, transaction.profileErr
	}
	if transaction.currentProfiles != nil {
		result := make([]iamv1.AuthorizationProfile, len(transaction.currentProfiles))
		for index, profile := range transaction.currentProfiles {
			result[index] = iamv1.CloneAuthorizationProfile(profile)
		}
		return result, nil
	}
	return iamv1.AllAuthorizationProfiles(), nil
}

func (transaction *coreTransaction) ListServiceRoleTemplates(_ context.Context, read AccountRead) (iamv1.ServiceRoleTemplateList, error) {
	transaction.serviceRoleTemplateListRead = &read
	templates := transaction.serviceRoleTemplates
	if templates == nil {
		var err error
		templates, err = authority.BuiltInServiceRoleTemplates()
		if err != nil {
			return iamv1.ServiceRoleTemplateList{}, ErrUnavailable
		}
	}
	items := make([]iamv1.ServiceRoleTemplate, 0, len(templates))
	for _, template := range templates {
		if template.Status == iamv1.ServiceRoleTemplateActive {
			items = append(items, template)
		}
	}
	slices.SortFunc(items, func(left, right iamv1.ServiceRoleTemplate) int {
		return strings.Compare(string(left.ID), string(right.ID))
	})
	return iamv1.ServiceRoleTemplateList{APIVersion: iamv1.APIVersion, Kind: "ServiceRoleTemplateList", Items: items}, nil
}

func (transaction *coreTransaction) ReadServiceRoleTemplate(_ context.Context,
	reference iamv1.ServiceRoleTemplateReference,
) (iamv1.ServiceRoleTemplate, bool, error) {
	templates := transaction.serviceRoleTemplates
	if templates == nil {
		var err error
		templates, err = authority.BuiltInServiceRoleTemplates()
		if err != nil {
			return iamv1.ServiceRoleTemplate{}, false, ErrUnavailable
		}
	}
	for _, template := range templates {
		if template.Reference() == reference {
			return template, true, nil
		}
	}
	return iamv1.ServiceRoleTemplate{}, false, nil
}

func (transaction *coreTransaction) LookupCurrentAuthorizationProfile(_ context.Context, reference iamv1.AuthorizationProfileReference) (iamv1.AuthorizationProfile, bool, error) {
	if transaction.profileErr != nil {
		return iamv1.AuthorizationProfile{}, false, transaction.profileErr
	}
	profiles, err := transaction.CurrentAuthorizationProfiles(context.Background())
	if err != nil {
		return iamv1.AuthorizationProfile{}, false, err
	}
	for _, profile := range profiles {
		if profile.Product == reference.Product && iamv1.CheckAuthorizationProfileReference(profile, reference) == nil {
			return profile, true, nil
		}
	}
	return iamv1.AuthorizationProfile{}, false, nil
}

func (*coreTransaction) LookupAuthorizationProfile(_ context.Context, reference iamv1.AuthorizationProfileReference) (iamv1.AuthorizationProfile, bool, error) {
	profile, found := iamv1.LookupAuthorizationProfile(reference.Product)
	if !found || iamv1.CheckAuthorizationProfileReference(profile, reference) != nil {
		return iamv1.AuthorizationProfile{}, false, nil
	}
	return profile, true, nil
}

func coreBootstrap(t *testing.T) iamv1.BootstrapDocument {
	t.Helper()
	service := func(purpose iamv1.ServicePurpose, principalID, credential string) iamv1.BootstrapServiceCredential {
		return iamv1.BootstrapServiceCredential{
			Purpose:     purpose,
			PrincipalID: iamv1.PrincipalID(principalID),
			Credential:  coreSecret(t, credential),
		}
	}
	return iamv1.BootstrapDocument{
		APIVersion:     iamv1.APIVersion,
		Kind:           "IAMBootstrap",
		InstallationID: "installation-example",
		Organization:   iamv1.InitialOrganization{ID: "organization-example", DisplayName: "Example Organization"},
		Administrator: iamv1.InitialAdministrator{
			ID:          "principal-admin",
			LoginName:   "admin",
			DisplayName: "Initial Administrator",
			Password:    coreSecret(t, "Initial-Admin-Password-49!"),
		},
		Services: []iamv1.BootstrapServiceCredential{
			service(iamv1.ServiceIAM, "service-iam", "mx1.IAMCoreCredential00000000000000000000001"),
			service(iamv1.ServicePlatform, "service-platform", "mx1.PlatformCoreCredential00000000000000000001"),
			service(iamv1.ServicePaaS, "service-paas", "mx1.PaaSCoreCredential0000000000000000000001"),
			service(iamv1.ServiceAudit, "service-audit", "mx1.AuditCoreCredential000000000000000000001"),
			service(iamv1.ServiceInstallationVerifier, "service-verifier", "mx1.VerifierCoreCredential000000000000000001"),
		},
	}
}

func coreServiceCredential(
	t *testing.T,
	document iamv1.BootstrapDocument,
	purpose iamv1.ServicePurpose,
) iamv1.Secret {
	t.Helper()
	for _, service := range document.Services {
		if service.Purpose == purpose {
			return service.Credential
		}
	}
	t.Fatalf("bootstrap service purpose %q is absent", purpose)
	return iamv1.Secret{}
}

func coreSecret(t *testing.T, value string) iamv1.Secret {
	t.Helper()
	secret, err := iamv1.NewSecret(value)
	if err != nil {
		t.Fatalf("create IAM test secret: %v", err)
	}
	return secret
}

func coreAuthorizationRequest(t *testing.T, request iamv1.AuthorizationRequest, mode iamv1.AuthorizationResourceMode, usage iamv1.AuthorizationCollectionUsage) iamv1.AuthorizationRequest {
	t.Helper()
	result, err := iamv1.NewAuthorizationRequest(request.Action, request.Resource, mode, usage, request.RequestID, request.CorrelationID)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAuthorizationRequestDigestCommitsEveryBindingAndDomain(t *testing.T) {
	request := coreAuthorizationRequest(t, iamv1.AuthorizationRequest{Action: iamv1.ActionIAMAccountRead,
		Resource: iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: "collection"}, RequestID: "request-digest", CorrelationID: "correlation-digest"},
		iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionList)
	for _, domain := range []string{"authorization", "installation-verification"} {
		baseline, err := digestSanitized(domain, request)
		if err != nil {
			t.Fatal(err)
		}
		for name, mutate := range map[string]func(*iamv1.AuthorizationRequest){
			"product":      func(r *iamv1.AuthorizationRequest) { r.Profile.Product = "other" },
			"revision":     func(r *iamv1.AuthorizationRequest) { r.Profile.Revision++ },
			"digest":       func(r *iamv1.AuthorizationRequest) { r.Profile.ContentDigest = "sha256:" + strings.Repeat("0", 64) },
			"mode":         func(r *iamv1.AuthorizationRequest) { r.ResourceMode = iamv1.AuthorizationResourceInstance },
			"usage":        func(r *iamv1.AuthorizationRequest) { r.CollectionUsage = iamv1.AuthorizationCollectionCreate },
			"usage absent": func(r *iamv1.AuthorizationRequest) { r.CollectionUsage = "" },
			"action":       func(r *iamv1.AuthorizationRequest) { r.Action = iamv1.ActionIAMAccountCreate },
			"kind":         func(r *iamv1.AuthorizationRequest) { r.Resource.Kind = iamv1.ResourceUser },
			"id":           func(r *iamv1.AuthorizationRequest) { r.Resource.ID = "account-other" },
			"request":      func(r *iamv1.AuthorizationRequest) { r.RequestID = "request-other" },
			"correlation":  func(r *iamv1.AuthorizationRequest) { r.CorrelationID = "correlation-other" },
		} {
			t.Run(domain+"/"+name, func(t *testing.T) {
				changed := request
				mutate(&changed)
				digest, err := digestSanitized(domain, changed)
				if err != nil || digest == baseline {
					t.Fatalf("binding not committed: %v", err)
				}
			})
		}
		repeated, err := digestSanitized(domain, request)
		if err != nil || repeated != baseline {
			t.Fatal("original digest changed")
		}
	}
	ordinary, _ := digestSanitized("authorization", request)
	probe, _ := digestSanitized("installation-verification", request)
	if ordinary == probe {
		t.Fatal("probe and ordinary authorization share a digest domain")
	}
}

func TestServiceEventsAndInboxUseTheSameClosedCatalog(t *testing.T) {
	now := time.Now()
	for _, item := range []struct {
		fact            iamv1.NotificationFact
		template, level string
		thresholds      []string
	}{
		{iamv1.ResourceWarning, "RESOURCE_WARNING", "WARNING", []string{"INFO", "WARNING"}},
		{iamv1.ResourceCritical, "RESOURCE_CRITICAL", "CRITICAL", []string{"INFO", "WARNING", "CRITICAL"}},
		{iamv1.ResourceRecovered, "RESOURCE_RECOVERED", "INFO", []string{"INFO"}},
		{iamv1.DeploymentSucceeded, "DEPLOYMENT_SUCCEEDED", "INFO", []string{"INFO"}},
		{iamv1.DeploymentFailed, "DEPLOYMENT_FAILED", "CRITICAL", []string{"INFO", "WARNING", "CRITICAL"}},
	} {
		event, err := iamv1.NewNotificationEvent("tenant", "service", "orders", "id", item.fact, now)
		if err != nil {
			t.Fatal(err)
		}
		f, ok := subscriptionEvent(event)
		if !ok || f.Account != "tenant" || f.Service != "service" || f.Resource != "orders" || f.ID != "id" ||
			!f.Occurred.Equal(now.Truncate(time.Microsecond)) {
			t.Fatal("wrong event binding")
		}
		found := 0
		for _, r := range authority.PersonalNotificationRules() {
			if r.Fact == event.Type {
				found++
				if r.Level != item.level || r.Template != item.template || !slices.Equal(r.Thresholds, item.thresholds) {
					t.Fatal("wrong level or template")
				}
			}
		}
		if found != 1 {
			t.Fatal("ambiguous source")
		}
		id := "c369cbed-eaa2-42c0-a9c6-26a2e039971e"
		p := iamv1.PersonalNotificationList{UnreadCount: 1, Through: id, Items: []iamv1.PersonalNotification{{ID: id, Type: item.template, Level: item.level, ResourceID: f.Resource, CreatedAt: f.Occurred}}}
		if !authority.ValidPersonalInbox(p, true) {
			t.Fatal("valid service item rejected")
		}
		p.Items[0].GroupID = "extra"
		if authority.ValidPersonalInbox(p, true) {
			t.Fatal("mixed resource and membership references")
		}
		for _, change := range []func(*auditv1.ExchangeEvent){
			func(e *auditv1.ExchangeEvent) { e.Source = "urn:matrix:notification:tenant/other/service" },
			func(e *auditv1.ExchangeEvent) { e.Subject = "resources/../orders" },
			func(e *auditv1.ExchangeEvent) { e.DataSchema = "unregistered" },
			func(e *auditv1.ExchangeEvent) { e.Data.OperationRef = "secret" },
			func(e *auditv1.ExchangeEvent) { e.Data.Result = auditv1.ResultCompleted },
			func(e *auditv1.ExchangeEvent) { e.Time = e.Time.Add(time.Nanosecond) },
			func(e *auditv1.ExchangeEvent) { e.Type = "iam.group-membership.created" },
		} {
			invalid := event
			change(&invalid)
			if _, ok := subscriptionEvent(invalid); ok {
				t.Fatal("extra data or alternate source accepted")
			}
		}
	}
	if _, err := iamv1.NewNotificationEvent("tenant", "service", "orders", "id", "unregistered", now); err == nil {
		t.Fatal("unknown fact")
	}
	mail := authority.SubscriptionMail{Recipient: "private@matrix.test"}
	if _, err := json.Marshal(mail); err == nil || strings.Contains(fmt.Sprintf("%+v %#v", mail, mail), mail.Recipient) {
		t.Fatal("contact disclosure")
	}
}
