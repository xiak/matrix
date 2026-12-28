package identityaccess

import (
	"context"
	"errors"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

type passwordDigestInput struct {
	RequestID           string          `json:"requestId"`
	SessionID           iamv1.SessionID `json:"sessionId"`
	RevokeOtherSessions bool            `json:"revokeOtherSessions"`
}

type createUserDigestInput struct {
	LoginName          string                              `json:"loginName"`
	DisplayName        string                              `json:"displayName"`
	PermissionBoundary *iamv1.CreateUserPermissionBoundary `json:"permissionBoundary"`
	RequestID          string                              `json:"requestId"`
}

type revokeDigestInput struct {
	ID        string `json:"id"`
	RequestID string `json:"requestId"`
}

func (service *Authority) PasswordRequirements(ctx context.Context, credential iamv1.Secret) (iamv1.PasswordRequirements, error) {
	var result iamv1.PasswordRequirements
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Principal.Type != iamv1.PrincipalUser {
			return ErrUnauthenticated
		}
		// Forced-change Sessions may read their rules, but no subject selector
		// or permission is inferred from this observation. SQL rechecks the
		// exact Session after the common Account -> USER lock barrier.
		result, err = tx.ReadPasswordRequirements(ctx, subject.Subject.Session)
		if err != nil {
			return err
		}
		if iamv1.ValidatePasswordRequirements(result) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return iamv1.PasswordRequirements{}, err
	}
	return result, nil
}

// PasswordInputRequirements authorizes the intended management operation, not
// a read of the caller's own policy. The write must repeat the full decision.
func (service *Authority) PasswordInputRequirements(ctx context.Context, credential iamv1.Secret,
	action iamv1.Action, id, requestID string) (iamv1.PasswordInputRequirements, error) {
	var zero iamv1.PasswordInputRequirements
	if iamv1.ValidateID("requestId", requestID) != nil {
		return zero, ErrInvalidArgument
	}
	mode := iamv1.AuthorizationResourceInstance
	var usage iamv1.AuthorizationCollectionUsage
	target := iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: id}
	switch action {
	case iamv1.ActionIAMAccountCreate, iamv1.ActionIAMUserCreate:
		if id != "" {
			return zero, ErrInvalidArgument
		}
		if action == iamv1.ActionIAMAccountCreate {
			mode, usage, target.ID = iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionCreate, "collection"
		}
	case iamv1.ActionIAMUserPasswordReset, iamv1.ActionIAMAccountRootCredentialsRecover:
		if iamv1.ValidateID("targetId", id) != nil {
			return zero, ErrInvalidArgument
		}
		if action == iamv1.ActionIAMUserPasswordReset {
			target.Kind = iamv1.ResourceUser
		}
	default:
		return zero, ErrInvalidArgument
	}
	return withAccountAuthorization(service, ctx, credential, action, mode, usage, target, requestID,
		func(ctx context.Context, tx Transaction, subject SessionCredential, decision iamv1.AuthorizationDecision, _ time.Time) (iamv1.PasswordInputRequirements, error) {
			read := AccountRead{AccountID: subject.Subject.Organization.ID, ActorPrincipalID: subject.Subject.Principal.ID,
				ActorSessionID: subject.Subject.Session.ID, DecisionID: decision.ID}
			var settings iamv1.AccountPasswordSettings
			var err error
			switch action {
			case iamv1.ActionIAMAccountCreate:
				settings = authority.DefaultPasswordSettings()
			case iamv1.ActionIAMUserCreate:
				var version uint64
				settings, version, err = tx.ReadUserCreationPasswordSettings(ctx, read)
				if err == nil && (version == 0 || version > 9007199254740991) {
					return zero, ErrUnavailable
				}
			default:
				settings, err = tx.ReadPasswordTargetSettings(ctx, read, action, id)
			}
			if err != nil {
				return zero, err
			}
			if action == iamv1.ActionIAMAccountRootCredentialsRecover && settings != authority.DefaultPasswordSettings() {
				return zero, ErrUnavailable
			}
			rules, err := authority.PasswordInputRules(settings)
			if err != nil {
				return zero, ErrUnavailable
			}
			return rules, nil
		})
}

func (service *Authority) Logout(
	ctx context.Context,
	credential iamv1.Secret,
	request iamv1.LogoutRequest,
) (iamv1.LogoutResponse, error) {
	return service.logout(ctx, credential, request, nil)
}

// The caller can request the external logout context only as part of the
// same authenticated transaction that irrevocably revokes this session.
func (service *Authority) logout(ctx context.Context, credential iamv1.Secret, request iamv1.LogoutRequest, federated *FederationLogin) (iamv1.LogoutResponse, error) {
	if iamv1.ValidateLogoutRequest(request) != nil {
		return iamv1.LogoutResponse{}, ErrInvalidArgument
	}
	requestDigest, err := digestSanitized("logout", request)
	if err != nil {
		return iamv1.LogoutResponse{}, err
	}
	var response iamv1.LogoutResponse
	err = service.withinTransaction(ctx, func(transactionContext context.Context, transaction Transaction) error {
		now, err := transactionTime(transactionContext, transaction)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(transactionContext, transaction, credential, now)
		if err != nil {
			return err
		}
		if federated != nil {
			if subject.Federation == nil {
				return ErrForbidden
			}
			*federated = *subject.Federation
		}
		event, err := service.newManagementEvent(
			subject,
			auditv1.ActionIAMSessionRevoked,
			auditv1.TargetSession,
			string(subject.Subject.Session.ID),
			"",
			requestDigest,
			request.RequestID,
			now,
		)
		if err != nil {
			return err
		}
		revocation, applied, err := transaction.RevokeSession(transactionContext, SessionRevocationMutation{
			AccountID:        subject.Subject.Organization.ID,
			SessionID:        subject.Subject.Session.ID,
			ActorPrincipalID: subject.Subject.Principal.ID,
			ActorSessionID:   subject.Subject.Session.ID,
			AuditEvent:       event,
		})
		if err != nil {
			return err
		}
		if !applied {
			return ErrUnavailable
		}
		response = iamv1.LogoutResponse{RevokedAt: revocation.RevokedAt}
		return nil
	})
	if err != nil {
		return iamv1.LogoutResponse{}, err
	}
	if iamv1.ValidateLogoutResponse(response) != nil {
		return iamv1.LogoutResponse{}, ErrUnavailable
	}
	return response, nil
}

func (service *Authority) ChangePassword(
	ctx context.Context,
	credential iamv1.Secret,
	request iamv1.ChangePasswordRequest,
) (iamv1.ChangePasswordResponse, error) {
	if iamv1.ValidateChangePasswordRequest(request) != nil {
		return iamv1.ChangePasswordResponse{}, ErrInvalidArgument
	}
	if authority.ValidatePassword(request.NewPassword) != nil {
		return iamv1.ChangePasswordResponse{}, ErrPasswordRejected
	}
	if err := service.acquirePasswordWork(ctx); err != nil {
		return iamv1.ChangePasswordResponse{}, err
	}
	defer service.releasePasswordWork()
	attemptID, err := service.config.NewID("password-attempt")
	if err != nil {
		return iamv1.ChangePasswordResponse{}, ErrUnavailable
	}
	var attempt PasswordAttempt
	var admitted bool
	err = service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		attempt, admitted, err = tx.ReservePasswordAttempt(ctx, PasswordAttemptRequest{ID: attemptID,
			AccountID: subject.Subject.Organization.ID, UserID: subject.Subject.Principal.ID, SessionID: subject.Subject.Session.ID, Purpose: PasswordAttemptChange})
		return err
	})
	if err != nil {
		return iamv1.ChangePasswordResponse{}, err
	}
	if err := service.verifyReservedPassword(ctx, request.CurrentPassword, attempt, admitted); err != nil {
		return iamv1.ChangePasswordResponse{}, err
	}
	if err := service.validatePasswordReplacement(ctx, request.NewPassword, attempt.PasswordSettings, attempt.PasswordHash, attempt.PasswordHistory, attempt.HistoryDigest); err != nil {
		if errors.Is(err, ErrInvalidArgument) {
			// Keep the already committed debit, but end this rejected change so
			// the user can submit a different new password within that budget.
			if rejected := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
				return tx.RejectPasswordAttempt(ctx, attempt)
			}); rejected != nil {
				return iamv1.ChangePasswordResponse{}, rejected
			}
		}
		return iamv1.ChangePasswordResponse{}, err
	}
	replacement, err := service.passwords.Hash(request.NewPassword)
	if err != nil {
		if errors.Is(err, authority.ErrWeakPassword) {
			return iamv1.ChangePasswordResponse{}, ErrPasswordRejected
		}
		return iamv1.ChangePasswordResponse{}, ErrUnavailable
	}
	var response iamv1.ChangePasswordResponse
	err = service.withinTransaction(ctx, func(transactionContext context.Context, transaction Transaction) error {
		now, err := transactionTime(transactionContext, transaction)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(transactionContext, transaction, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Organization.ID != attempt.AccountID || subject.Subject.Principal.ID != attempt.PrincipalID ||
			subject.Subject.Session.ID != attempt.SessionID || subject.CredentialGeneration != attempt.CredentialGeneration {
			return ErrUnauthenticated
		}
		revokeOthers := subject.Subject.Principal.MustChangePassword || request.RevokeOtherSessions == nil || *request.RevokeOtherSessions
		requestDigest, err := digestSanitized("password-change", passwordDigestInput{
			RequestID: request.RequestID, SessionID: subject.Subject.Session.ID, RevokeOtherSessions: revokeOthers,
		})
		if err != nil {
			return err
		}
		event, err := service.newManagementEvent(
			subject,
			auditv1.ActionIAMUserPasswordChanged,
			auditv1.TargetUser,
			string(subject.Subject.Principal.ID),
			"",
			requestDigest,
			request.RequestID,
			now,
		)
		if err != nil {
			return err
		}
		response, err = transaction.ChangePassword(transactionContext, PasswordMutation{
			AttemptID:               attempt.ID,
			AttemptSequence:         attempt.Sequence,
			AccountID:               subject.Subject.Organization.ID,
			PrincipalID:             subject.Subject.Principal.ID,
			SessionID:               subject.Subject.Session.ID,
			RevokeOtherSessions:     revokeOthers,
			ExpectedPasswordHash:    attempt.PasswordHash,
			ExpectedHistoryDigest:   attempt.HistoryDigest,
			ExpectedSettingsVersion: attempt.SettingsVersion,
			NewPasswordHash:         replacement,
			AuditEvent:              event,
		})
		return err
	})
	if err != nil {
		return iamv1.ChangePasswordResponse{}, err
	}
	if iamv1.ValidateChangePasswordResponse(response) != nil {
		return iamv1.ChangePasswordResponse{}, ErrUnavailable
	}
	return response, nil
}

// Only authenticated, purpose-limited preparation supplies these verifiers.
// The caller holds a bounded work slot, not a database transaction. The final
// write must compare the same history commitment as well as credential state.
func (service *Authority) validatePasswordReplacement(ctx context.Context, password iamv1.Secret, settings iamv1.AccountPasswordSettings, current authority.PasswordHash,
	history []authority.PasswordHash, commitment string) error {
	if history == nil || iamv1.ValidateDigest("historyDigest", commitment) != nil || iamv1.ValidateAccountPasswordSettings(settings) != nil {
		return ErrUnavailable
	}
	if err := service.passwords.ValidateReplacement(ctx, password, settings, current, history); err != nil {
		if errors.Is(err, authority.ErrWeakPassword) {
			return ErrPasswordRejected
		}
		return ErrUnavailable
	}
	return nil
}

func (service *Authority) CreateUser(
	ctx context.Context,
	credential iamv1.Secret,
	request iamv1.CreateUserRequest,
) (iamv1.User, error) {
	if iamv1.ValidateCreateUserRequest(request) != nil {
		return iamv1.User{}, ErrInvalidArgument
	}
	if authority.ValidatePassword(request.InitialPassword) != nil {
		return iamv1.User{}, ErrPasswordRejected
	}
	requestDigest, err := digestSanitized("user-create", createUserDigestInput{
		LoginName: request.LoginName, DisplayName: request.DisplayName,
		PermissionBoundary: request.PermissionBoundary, RequestID: request.RequestID,
	})
	if err != nil {
		return iamv1.User{}, err
	}
	if err := service.acquirePasswordWork(ctx); err != nil {
		return iamv1.User{}, err
	}
	defer service.releasePasswordWork()
	var originalSession iamv1.Session
	var settingsVersion uint64
	settings, err := withAccountAuthorization(service, ctx, credential, iamv1.ActionIAMUserCreate,
		iamv1.AuthorizationResourceInstance, "", iamv1.ResourceReference{Kind: iamv1.ResourceAccount}, request.RequestID,
		func(ctx context.Context, tx Transaction, subject SessionCredential, decision iamv1.AuthorizationDecision, _ time.Time) (iamv1.AccountPasswordSettings, error) {
			originalSession = subject.Subject.Session
			result, version, err := tx.ReadUserCreationPasswordSettings(ctx, AccountRead{
				AccountID: subject.Subject.Organization.ID, ActorPrincipalID: subject.Subject.Principal.ID, DecisionID: decision.ID})
			settingsVersion = version
			return result, err
		})
	if err != nil {
		return iamv1.User{}, err
	}
	if settingsVersion == 0 || settingsVersion > 9007199254740991 || iamv1.ValidateAccountPasswordSettings(settings) != nil {
		return iamv1.User{}, ErrUnavailable
	}
	if authority.ValidatePasswordWithSettings(request.InitialPassword, settings) != nil {
		return iamv1.User{}, ErrPasswordRejected
	}
	passwordHash, err := service.passwords.Hash(request.InitialPassword)
	if err != nil {
		return iamv1.User{}, ErrUnavailable
	}
	var created iamv1.User
	denied := false
	err = service.withinTransaction(ctx, func(transactionContext context.Context, transaction Transaction) error {
		denied = false
		now, err := transactionTime(transactionContext, transaction)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(transactionContext, transaction, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Session.ID != originalSession.ID || subject.Subject.Organization.ID != originalSession.AccountID ||
			subject.Subject.Principal.ID != originalSession.PrincipalID {
			return ErrForbidden
		}
		decision, err := service.managementDecision(
			transactionContext,
			transaction,
			subject,
			iamv1.ActionIAMUserCreate,
			iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: string(subject.Subject.Organization.ID)},
			iamv1.AuthorizationResourceInstance, "",
			request.RequestID,
			now,
		)
		if err != nil {
			return err
		}
		if !decision.Allowed {
			denied = true
			return nil
		}
		principalID, err := service.config.NewID("principal")
		if err != nil {
			return ErrUnavailable
		}
		boundaryID := ""
		boundaryPolicyID := iamv1.PolicyID("")
		var boundaryPolicyResourceVersion uint64
		if request.PermissionBoundary != nil {
			boundaryID, err = service.config.NewID("boundary")
			if err != nil {
				return ErrUnavailable
			}
			boundaryPolicyID = request.PermissionBoundary.PolicyID
			boundaryPolicyResourceVersion = request.PermissionBoundary.PolicyResourceVersion
		}
		proposed := iamv1.User{
			APIVersion:         iamv1.APIVersion,
			Kind:               "User",
			ID:                 iamv1.PrincipalID(principalID),
			AccountID:          subject.Subject.Organization.ID,
			LoginName:          request.LoginName,
			DisplayName:        request.DisplayName,
			Status:             iamv1.PrincipalActive,
			MustChangePassword: true,
			ResourceVersion:    1,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		event, err := service.newManagementEvent(
			subject,
			auditv1.ActionIAMUserCreated,
			auditv1.TargetUser,
			principalID,
			decision.ID,
			requestDigest,
			request.RequestID,
			now,
		)
		if err != nil {
			return err
		}
		created, err = transaction.CreateUser(transactionContext, UserMutation{
			User:                          proposed,
			PasswordHash:                  passwordHash,
			ExpectedSettingsVersion:       settingsVersion,
			ActorPrincipalID:              subject.Subject.Principal.ID,
			ActorSessionID:                subject.Subject.Session.ID,
			BoundaryID:                    boundaryID,
			BoundaryPolicyID:              boundaryPolicyID,
			BoundaryPolicyResourceVersion: boundaryPolicyResourceVersion,
			DecisionID:                    decision.ID,
			AuditEvent:                    event,
		})
		return err
	})
	if err != nil {
		return iamv1.User{}, err
	}
	if denied {
		return iamv1.User{}, ErrForbidden
	}
	if iamv1.ValidateUser(created) != nil {
		return iamv1.User{}, ErrUnavailable
	}
	return created, nil
}

func (service *Authority) CreatePolicyAttachment(ctx context.Context, credential iamv1.Secret, request iamv1.CreatePolicyAttachmentRequest) (iamv1.PolicyAttachment, error) {
	if iamv1.ValidateCreatePolicyAttachmentRequest(request) != nil {
		return iamv1.PolicyAttachment{}, ErrInvalidArgument
	}
	requestDigest, err := digestSanitized("policy-attachment-create", request)
	if err != nil {
		return iamv1.PolicyAttachment{}, err
	}
	var stored iamv1.PolicyAttachment
	denied := false
	err = service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		denied = false
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		policy, found, err := tx.LookupPolicy(ctx, subject.Subject.Organization.ID, request.PolicyID)
		if err != nil {
			return err
		}
		if !found || policy.Status != iamv1.PolicyActive || (policy.Scope != iamv1.AuthorityScopeTenant && policy.Scope != iamv1.AuthorityScopeInstallation) {
			return ErrForbidden
		}
		if iamv1.ValidatePolicy(policy) != nil {
			return ErrUnavailable
		}
		if policy.AccountID != "" && policy.AccountID != subject.Subject.Organization.ID {
			return ErrForbidden
		}
		action, fact := iamv1.ActionIAMPolicyAttachmentCreate, auditv1.ActionIAMPolicyAttachmentCreated
		resourceKind := iamv1.ResourceUser
		if request.Target.Kind == iamv1.PolicyTargetGroup || request.Target.Kind == iamv1.PolicyTargetRole {
			if policy.Scope != iamv1.AuthorityScopeTenant {
				return ErrForbidden
			}
			action, resourceKind = iamv1.ActionIAMGroupPolicyAttachmentCreate, iamv1.ResourceGroup
			if request.Target.Kind == iamv1.PolicyTargetRole {
				action, resourceKind = iamv1.ActionIAMRolePolicyAttachmentCreate, iamv1.ResourceRole
			}
		} else if policy.Scope == iamv1.AuthorityScopeInstallation {
			action, fact = iamv1.ActionIAMPlatformPolicyAttachmentCreate, auditv1.ActionIAMPlatformPolicyAttachmentCreated
		}
		decision, err := service.managementDecision(ctx, tx, subject, action,
			iamv1.ResourceReference{Kind: resourceKind, ID: request.Target.ID}, iamv1.AuthorizationResourceInstance, "", request.RequestID, now)
		if err != nil {
			return err
		}
		if !decision.Allowed {
			denied = true
			return nil
		}
		if policy.ResourceVersion != request.PolicyResourceVersion {
			return ErrConflict
		}
		identityDigest, err := digestSanitized("policy-attachment-identity", struct {
			AccountID iamv1.AccountID   `json:"accountId"`
			ActorID   iamv1.PrincipalID `json:"actorId"`
			RequestID string            `json:"requestId"`
		}{subject.Subject.Organization.ID, subject.Subject.Principal.ID, request.RequestID})
		if err != nil {
			return err
		}
		attachment := iamv1.PolicyAttachment{APIVersion: iamv1.APIVersion, Kind: "PolicyAttachment",
			ID: iamv1.PolicyAttachmentID("attachment-" + identityDigest[len("sha256:"):]), AccountID: subject.Subject.Organization.ID,
			Target: request.Target, PolicyID: policy.ID, Scope: policy.Scope, ResourceVersion: 1, CreatedAt: now, UpdatedAt: now}
		if policy.Scope == iamv1.AuthorityScopeInstallation {
			attachment.InstallationID = subject.Subject.InstallationID
		}
		event, err := service.newManagementEvent(subject, fact, auditv1.TargetPolicyAttachment, string(attachment.ID), decision.ID, requestDigest, request.RequestID, now)
		if err != nil {
			return err
		}
		stored, err = tx.CreatePolicyAttachment(ctx, PolicyAttachmentMutation{Attachment: attachment,
			PolicyResourceVersion: request.PolicyResourceVersion, ActorPrincipalID: subject.Subject.Principal.ID,
			ActorSessionID: subject.Subject.Session.ID, DecisionID: decision.ID, AuditEvent: event})
		return err
	})
	if err != nil {
		return iamv1.PolicyAttachment{}, err
	}
	if denied {
		return iamv1.PolicyAttachment{}, ErrForbidden
	}
	if iamv1.ValidatePolicyAttachment(stored) != nil {
		return iamv1.PolicyAttachment{}, ErrUnavailable
	}
	return stored, nil
}

func (service *Authority) RevokePolicyAttachment(ctx context.Context, credential iamv1.Secret, id iamv1.PolicyAttachmentID, request iamv1.RevokePolicyAttachmentRequest) (iamv1.Revocation, error) {
	if iamv1.ValidateID("attachmentId", string(id)) != nil || iamv1.ValidateRevokePolicyAttachmentRequest(request) != nil {
		return iamv1.Revocation{}, ErrInvalidArgument
	}
	digest, err := digestSanitized("policy-attachment-revoke", struct {
		ID      iamv1.PolicyAttachmentID            `json:"id"`
		Request iamv1.RevokePolicyAttachmentRequest `json:"request"`
	}{id, request})
	if err != nil {
		return iamv1.Revocation{}, err
	}
	var result iamv1.Revocation
	denied := false
	err = service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		denied = false
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		attachment, found, err := tx.LookupPolicyAttachment(ctx, subject.Subject.Organization.ID, id)
		if err != nil {
			return err
		}
		if !found {
			return ErrForbidden
		}
		if iamv1.ValidatePolicyAttachment(attachment) != nil {
			return ErrUnavailable
		}
		if attachment.AccountID != subject.Subject.Organization.ID ||
			(attachment.Target.Kind != iamv1.PolicyTargetUser && attachment.Target.Kind != iamv1.PolicyTargetGroup && attachment.Target.Kind != iamv1.PolicyTargetRole) {
			return ErrForbidden
		}
		action, fact := iamv1.ActionIAMPolicyAttachmentRevoke, auditv1.ActionIAMPolicyAttachmentRevoked
		if attachment.Target.Kind == iamv1.PolicyTargetGroup || attachment.Target.Kind == iamv1.PolicyTargetRole {
			if attachment.Scope != iamv1.AuthorityScopeTenant {
				return ErrForbidden
			}
			action = iamv1.ActionIAMGroupPolicyAttachmentRevoke
			if attachment.Target.Kind == iamv1.PolicyTargetRole {
				action = iamv1.ActionIAMRolePolicyAttachmentRevoke
			}
		} else if attachment.Scope == iamv1.AuthorityScopeInstallation {
			action, fact = iamv1.ActionIAMPlatformPolicyAttachmentRevoke, auditv1.ActionIAMPlatformPolicyAttachmentRevoked
			if attachment.InstallationID != subject.Subject.InstallationID {
				return ErrForbidden
			}
		} else if attachment.Scope != iamv1.AuthorityScopeTenant {
			return ErrForbidden
		}
		decision, err := service.managementDecision(ctx, tx, subject, action,
			iamv1.ResourceReference{Kind: iamv1.ResourcePolicyAttachment, ID: string(id)}, iamv1.AuthorizationResourceInstance, "", request.RequestID, now)
		if err != nil {
			return err
		}
		if !decision.Allowed {
			denied = true
			return nil
		}
		event, err := service.newManagementEvent(subject, fact, auditv1.TargetPolicyAttachment, string(id), decision.ID, digest, request.RequestID, now)
		if err != nil {
			return err
		}
		result, _, err = tx.RevokePolicyAttachment(ctx, PolicyAttachmentRevocationMutation{AccountID: subject.Subject.Organization.ID,
			AttachmentID: id, ResourceVersion: request.ResourceVersion, ActorPrincipalID: subject.Subject.Principal.ID,
			ActorSessionID: subject.Subject.Session.ID, DecisionID: decision.ID, AuditEvent: event})
		return err
	})
	if err != nil {
		return iamv1.Revocation{}, err
	}
	if denied {
		return iamv1.Revocation{}, ErrForbidden
	}
	if iamv1.ValidateRevocation(result) != nil {
		return iamv1.Revocation{}, ErrUnavailable
	}
	return result, nil
}

func (service *Authority) PolicyAttachmentChangeByRequest(
	ctx context.Context,
	credential iamv1.Secret,
	originalRequestID string,
	readRequestID string,
) (iamv1.PolicyAttachmentChange, bool, error) {
	if iamv1.ValidateID("requestId", originalRequestID) != nil || iamv1.ValidateID("readRequestId", readRequestID) != nil {
		return iamv1.PolicyAttachmentChange{}, false, ErrInvalidArgument
	}
	var result iamv1.PolicyAttachmentChange
	found, denied := false, false
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		found, denied = false, false
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		lookup := PolicyAttachmentChangeLookup{AccountID: subject.Subject.Organization.ID,
			ActorPrincipalID: subject.Subject.Principal.ID, ActorSessionID: subject.Subject.Session.ID, RequestID: originalRequestID}
		reference, exists, err := tx.LookupPolicyAttachmentChangeReference(ctx, lookup)
		if err != nil || !exists {
			return err
		}
		found = true
		if reference.AccountID != lookup.AccountID || reference.ActorPrincipalID != lookup.ActorPrincipalID ||
			reference.RequestID != lookup.RequestID || iamv1.ValidateID("attachmentId", string(reference.AttachmentID)) != nil {
			return ErrUnavailable
		}
		action := iamv1.ActionIAMPolicyAttachmentChangeRead
		switch reference.Scope {
		case iamv1.AuthorityScopeTenant:
			if reference.InstallationID != "" {
				return ErrUnavailable
			}
		case iamv1.AuthorityScopeInstallation:
			if reference.InstallationID == "" || reference.InstallationID != subject.Subject.InstallationID {
				return ErrUnavailable
			}
			action = iamv1.ActionIAMPlatformPolicyAttachmentChangeRead
		default:
			return ErrUnavailable
		}
		decision, err := service.managementDecision(ctx, tx, subject, action,
			iamv1.ResourceReference{Kind: iamv1.ResourcePolicyAttachment, ID: string(reference.AttachmentID)},
			iamv1.AuthorizationResourceInstance, "", readRequestID, now)
		if err != nil {
			return err
		}
		if !decision.Allowed {
			denied = true
			return nil
		}
		result, err = tx.ReadPolicyAttachmentChange(ctx, PolicyAttachmentChangeRead{
			PolicyAttachmentChangeLookup: lookup, Reference: reference, DecisionID: decision.ID,
		})
		return err
	})
	if err != nil {
		return iamv1.PolicyAttachmentChange{}, false, err
	}
	if denied {
		return iamv1.PolicyAttachmentChange{}, true, ErrForbidden
	}
	if !found {
		return iamv1.PolicyAttachmentChange{}, false, nil
	}
	if iamv1.ValidatePolicyAttachmentChange(result) != nil || result.AccountID == "" || result.RequestID != originalRequestID {
		return iamv1.PolicyAttachmentChange{}, true, ErrUnavailable
	}
	return result, true, nil
}

func (service *Authority) RevokeOtherSessions(ctx context.Context, credential iamv1.Secret, request iamv1.RevokeSessionRequest) (iamv1.RevokeOtherSessionsResponse, error) {
	if iamv1.ValidateRevokeSessionRequest(request) != nil {
		return iamv1.RevokeOtherSessionsResponse{}, ErrInvalidArgument
	}
	var result iamv1.RevokeOtherSessionsResponse
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Principal.Type != iamv1.PrincipalUser {
			return ErrUnauthenticated
		}
		input := struct {
			ActorSessionID iamv1.SessionID `json:"actorSessionId"`
			RequestID      string          `json:"requestId"`
		}{subject.Subject.Session.ID, request.RequestID}
		digest, err := digestSanitized("revoke-other-sessions", input)
		if err != nil {
			return err
		}
		event, err := service.newManagementEvent(subject, auditv1.ActionIAMOtherSessionsRevoked, auditv1.TargetPrincipal,
			string(subject.Subject.Principal.ID), "", digest, request.RequestID, now)
		if err != nil {
			return err
		}
		result, err = tx.RevokeOtherSessions(ctx, OtherSessionRevocationMutation{AccountID: subject.Subject.Organization.ID,
			UserID: subject.Subject.Principal.ID, ActorSessionID: subject.Subject.Session.ID, AuditEvent: event})
		if err != nil {
			return err
		}
		if iamv1.ValidateRevokeOtherSessionsResponse(result) != nil || result.AccountID != subject.Subject.Organization.ID ||
			result.UserID != subject.Subject.Principal.ID || result.CurrentSessionID != subject.Subject.Session.ID ||
			result.RequestID != request.RequestID || result.CompletedAt.After(now) ||
			(result.Outcome == "APPLIED" && !result.CompletedAt.Equal(now)) {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return iamv1.RevokeOtherSessionsResponse{}, err
	}
	return result, nil
}

func (service *Authority) RevokeOwnSession(ctx context.Context, credential iamv1.Secret, sessionID iamv1.SessionID, request iamv1.RevokeSessionRequest) (iamv1.RevokeOwnSessionResponse, error) {
	if iamv1.ValidateID("sessionId", string(sessionID)) != nil || iamv1.ValidateRevokeSessionRequest(request) != nil {
		return iamv1.RevokeOwnSessionResponse{}, ErrInvalidArgument
	}
	var result iamv1.RevokeOwnSessionResponse
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Principal.Type != iamv1.PrincipalUser {
			return ErrUnauthenticated
		}
		if sessionID == subject.Subject.Session.ID {
			return ErrConflict
		}
		input := struct {
			ActorSessionID iamv1.SessionID `json:"actorSessionId"`
			SessionID      iamv1.SessionID `json:"sessionId"`
			RequestID      string          `json:"requestId"`
		}{subject.Subject.Session.ID, sessionID, request.RequestID}
		digest, err := digestSanitized("revoke-own-session", input)
		if err != nil {
			return err
		}
		event, err := service.newManagementEvent(subject, auditv1.ActionIAMSessionRevoked, auditv1.TargetSession,
			string(sessionID), "", digest, request.RequestID, now)
		if err != nil {
			return err
		}
		revocation, applied, err := tx.RevokeSession(ctx, SessionRevocationMutation{AccountID: subject.Subject.Organization.ID,
			SessionID: sessionID, ActorPrincipalID: subject.Subject.Principal.ID, ActorSessionID: subject.Subject.Session.ID, AuditEvent: event})
		if err != nil {
			return err
		}
		outcome := "EQUAL_REPLAY"
		if applied {
			outcome = "APPLIED"
		}
		result = iamv1.RevokeOwnSessionResponse{Outcome: outcome, Revocation: revocation}
		if iamv1.ValidateRevokeOwnSessionResponse(result) != nil || revocation.ID != string(sessionID) {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return iamv1.RevokeOwnSessionResponse{}, err
	}
	return result, nil
}

func (service *Authority) RevokeSession(
	ctx context.Context,
	credential iamv1.Secret,
	sessionID iamv1.SessionID,
	request iamv1.RevokeSessionRequest,
) (iamv1.Revocation, error) {
	if iamv1.ValidateID("sessionId", string(sessionID)) != nil ||
		iamv1.ValidateRevokeSessionRequest(request) != nil {
		return iamv1.Revocation{}, ErrInvalidArgument
	}
	return service.revokeManagedResource(
		ctx,
		credential,
		request.RequestID,
		iamv1.ActionIAMSessionRevoke,
		iamv1.ResourceReference{Kind: iamv1.ResourceSession, ID: string(sessionID)},
		auditv1.ActionIAMSessionRevoked,
		auditv1.TargetSession,
		func(
			transactionContext context.Context,
			transaction Transaction,
			subject SessionCredential,
			decision iamv1.AuthorizationDecision,
			event auditv1.Event,
		) (iamv1.Revocation, bool, error) {
			return transaction.RevokeSession(transactionContext, SessionRevocationMutation{
				AccountID:        subject.Subject.Organization.ID,
				SessionID:        sessionID,
				ActorPrincipalID: subject.Subject.Principal.ID,
				ActorSessionID:   subject.Subject.Session.ID,
				DecisionID:       decision.ID,
				AuditEvent:       event,
			})
		},
	)
}

type revokeMutation func(
	context.Context,
	Transaction,
	SessionCredential,
	iamv1.AuthorizationDecision,
	auditv1.Event,
) (iamv1.Revocation, bool, error)

func (service *Authority) revokeManagedResource(
	ctx context.Context,
	credential iamv1.Secret,
	requestID string,
	action iamv1.Action,
	resource iamv1.ResourceReference,
	auditAction auditv1.Action,
	targetKind auditv1.TargetKind,
	mutate revokeMutation,
) (iamv1.Revocation, error) {
	requestDigest, err := digestSanitized("revoke", revokeDigestInput{ID: resource.ID, RequestID: requestID})
	if err != nil {
		return iamv1.Revocation{}, err
	}
	var result iamv1.Revocation
	denied := false
	err = service.withinTransaction(ctx, func(transactionContext context.Context, transaction Transaction) error {
		denied = false
		now, err := transactionTime(transactionContext, transaction)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(transactionContext, transaction, credential, now)
		if err != nil {
			return err
		}
		decision, err := service.managementDecision(
			transactionContext,
			transaction,
			subject,
			action,
			resource,
			iamv1.AuthorizationResourceInstance, "",
			requestID,
			now,
		)
		if err != nil {
			return err
		}
		if !decision.Allowed {
			denied = true
			return nil
		}
		event, err := service.newManagementEvent(
			subject,
			auditAction,
			targetKind,
			resource.ID,
			decision.ID,
			requestDigest,
			requestID,
			now,
		)
		if err != nil {
			return err
		}
		result, _, err = mutate(transactionContext, transaction, subject, decision, event)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return iamv1.Revocation{}, err
	}
	if denied {
		return iamv1.Revocation{}, ErrForbidden
	}
	if iamv1.ValidateRevocation(result) != nil {
		return iamv1.Revocation{}, ErrUnavailable
	}
	return result, nil
}

func (service *Authority) managementDecision(
	ctx context.Context,
	transaction Transaction,
	subject SessionCredential,
	action iamv1.Action,
	resource iamv1.ResourceReference,
	mode iamv1.AuthorizationResourceMode,
	usage iamv1.AuthorizationCollectionUsage,
	requestID string,
	now time.Time,
) (iamv1.AuthorizationDecision, error) {
	if err := transaction.CheckCurrentAuthorizationProfiles(ctx); err != nil {
		return iamv1.AuthorizationDecision{}, err
	}
	request, err := iamv1.NewAuthorizationRequest(action, resource, mode, usage, requestID, requestID)
	if err != nil {
		return iamv1.AuthorizationDecision{}, ErrUnavailable
	}
	requestDigest, err := digestSanitized("authorization", request)
	if err != nil {
		return iamv1.AuthorizationDecision{}, err
	}
	decisionID, err := service.config.NewID("decision")
	if err != nil {
		return iamv1.AuthorizationDecision{}, ErrUnavailable
	}
	decision, err := authority.Decide(
		subject.Subject,
		iamv1.ServiceIAM,
		request,
		iamv1.DecisionID(decisionID),
		now,
	)
	if err != nil {
		return iamv1.AuthorizationDecision{}, ErrUnavailable
	}
	eventID, err := service.config.NewID("event")
	if err != nil {
		return iamv1.AuthorizationDecision{}, ErrUnavailable
	}
	result := auditv1.ResultDenied
	if decision.Allowed {
		result = auditv1.ResultAllowed
	}
	event, err := newAuditEvent(
		eventID,
		subject.Subject.Organization.ID,
		"",
		auditv1.ActorReference{
			Type: auditv1.ActorType(subject.Subject.Principal.Type),
			ID:   auditv1.ActorID(subject.Subject.Principal.ID),
		},
		auditv1.ActionIAMAuthorizationDecided,
		auditv1.TargetReference{Kind: auditv1.TargetAuthorizationDecision, ID: decisionID},
		result,
		decision.ID,
		requestDigest,
		requestID,
		requestID,
		now,
	)
	if err != nil {
		return iamv1.AuthorizationDecision{}, err
	}
	if err := transaction.RecordAuthorizations(ctx, AuthorizationMutation{
		AccountID:        subject.Subject.Organization.ID,
		Subject:          iamv1.Subject{Type: iamv1.SubjectType(subject.Subject.Principal.Type), ID: string(subject.Subject.Principal.ID)},
		Request:          request,
		Decision:         decision.AuthorizationDecision,
		PolicyEvidence:   decision.PolicyEvidence,
		BoundaryEvidence: decision.BoundaryEvidence,
		AuditEvent:       event,
	}); err != nil {
		return iamv1.AuthorizationDecision{}, err
	}
	return decision.AuthorizationDecision, nil
}

func (service *Authority) newManagementEvent(
	subject SessionCredential,
	action auditv1.Action,
	targetKind auditv1.TargetKind,
	targetID string,
	decisionID iamv1.DecisionID,
	requestDigest string,
	requestID string,
	now time.Time,
) (auditv1.Event, error) {
	eventID, err := service.config.NewID("event")
	if err != nil {
		return auditv1.Event{}, ErrUnavailable
	}
	tenant, installation := subject.Subject.Organization.ID, ""
	contract, known := auditv1.ContractForAction(action)
	if !known {
		return auditv1.Event{}, ErrUnavailable
	}
	if contract.PlatformOnly {
		tenant, installation = "", subject.Subject.InstallationID
	}
	return newAuditEvent(
		eventID,
		tenant,
		installation,
		auditv1.ActorReference{
			Type: auditv1.ActorType(subject.Subject.Principal.Type),
			ID:   auditv1.ActorID(subject.Subject.Principal.ID),
		},
		action,
		auditv1.TargetReference{Kind: targetKind, ID: targetID},
		auditv1.ResultSucceeded,
		decisionID,
		requestDigest,
		requestID,
		requestID,
		now,
	)
}
