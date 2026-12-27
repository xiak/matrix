package identityaccess

import (
	"context"
	"errors"
	"strings"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

const dummyPasswordHash = authority.PasswordHash(
	"$matrix-iam-v1$argon2id$v=19$m=65536,t=3,p=1$" +
		"AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
)

type loginDigestInput struct {
	LoginName string `json:"loginName"`
	RequestID string `json:"requestId"`
}

// CurrentSession is a read of the existing authority, never a new issuance or
// activity touch. Reloading a page cannot extend the idle or absolute deadline.
type CurrentSession struct {
	Identity           *iamv1.CurrentIdentity `json:"-"`
	Session            iamv1.Session          `json:"session"`
	LoginName          string                 `json:"loginName"`
	MustChangePassword bool                   `json:"mustChangePassword"`
}

func (service *Authority) CurrentSession(ctx context.Context, credential iamv1.Secret, includeIdentity bool) (CurrentSession, error) {
	var result CurrentSession
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		binding, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		subject := binding.Subject
		if subject.Organization.Status != iamv1.AccountActive || subject.Principal.Status != iamv1.PrincipalActive {
			return ErrUnauthenticated
		}
		projectIdentity := includeIdentity && !subject.Principal.MustChangePassword
		if projectIdentity {
			if err := tx.CheckCurrentAuthorizationProfiles(ctx); err != nil {
				return err
			}
		}
		account, err := tx.ReadAccount(ctx, subject.Organization.ID, subject.Principal.ID)
		if err != nil {
			return err
		}
		if iamv1.ValidateAccount(account) != nil || account.ID != subject.Organization.ID {
			return ErrUnavailable
		}
		if account.Status != iamv1.AccountActive {
			return ErrUnauthenticated
		}
		loginName := subject.Principal.LoginName
		if account.RootIdentity.PrincipalID != subject.Principal.ID {
			// Preserve the account-qualified member identity after reload. A bare
			// member name must never be presented as an account root login.
			loginName += "@" + string(account.ID)
		}
		result = CurrentSession{Session: subject.Session, LoginName: loginName,
			MustChangePassword: subject.Principal.MustChangePassword}
		if projectIdentity {
			identity, err := projectCurrentIdentity(ctx, tx, binding, account, now)
			if err != nil {
				return err
			}
			result.Identity = &identity
		}
		return nil
	})
	if err != nil {
		return CurrentSession{}, err
	}
	return result, nil
}

func (service *Authority) Login(
	ctx context.Context,
	request iamv1.LoginRequest,
) (iamv1.LoginResponse, error) {
	if iamv1.ValidateLoginRequest(request) != nil {
		return iamv1.LoginResponse{}, ErrInvalidArgument
	}
	if err := service.acquirePasswordWork(ctx); err != nil {
		return iamv1.LoginResponse{}, err
	}
	defer service.releasePasswordWork()
	attemptID, err := service.config.NewID("password-attempt")
	if err != nil {
		return iamv1.LoginResponse{}, ErrUnavailable
	}
	var attempt PasswordAttempt
	var admitted bool
	err = service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		if err := service.checkTOTPCustody(ctx, tx); err != nil {
			return err
		}
		var err error
		attempt, admitted, err = tx.ReservePasswordAttempt(ctx, PasswordAttemptRequest{ID: attemptID, LoginName: request.LoginName, Purpose: PasswordAttemptLogin})
		return err
	})
	if err != nil {
		return iamv1.LoginResponse{}, err
	}
	if err := service.verifyReservedPassword(ctx, request.Password, attempt, admitted); err != nil {
		return iamv1.LoginResponse{}, err
	}
	requestDigest, err := digestSanitized("login", loginDigestInput{
		LoginName: request.LoginName,
		RequestID: request.RequestID,
	})
	if err != nil {
		return iamv1.LoginResponse{}, err
	}
	var response iamv1.LoginResponse
	err = service.withinTransaction(ctx, func(transactionContext context.Context, transaction Transaction) error {
		if err := service.checkTOTPCustody(transactionContext, transaction); err != nil {
			return err
		}
		state, err := transaction.ReadLoginAuthenticationState(transactionContext, attempt.AccountID, attempt.PrincipalID)
		if err != nil {
			return err
		}
		if !state.validPasswordExpiry() {
			return ErrUnavailable
		}
		switch state.State {
		case "BOUND", "RECOVERY_REQUIRED":
			response, err = service.createLoginChallenge(transactionContext, transaction, attempt, state, request.RequestID, requestDigest)
			return err
		case "NEVER_BOUND", "REMOVED":
			if state.FactorID != "" || (state.State == "NEVER_BOUND" && state.Revision != 1) || (state.State == "REMOVED" && state.Revision < 3) {
				return ErrUnavailable
			}
			if state.PasswordResetReason != "" && state.PasswordExpiryMode == iamv1.PasswordExpiryAdminReset {
				response, err = service.requirePasswordReset(transactionContext, transaction, PasswordResetRequirement{PasswordAttempt: &attempt}, request.RequestID, requestDigest)
				return err
			}
			if state.EnrollmentRequired || state.PasswordResetReason != "" {
				response, err = service.createLoginChallenge(transactionContext, transaction, attempt, state, request.RequestID, requestDigest)
				return err
			}
		default:
			// Unknown history is never a password-only fallback. The SQL
			// challenge issuer separately requires exact recovery lineage.
			return ErrUnauthenticated
		}
		mutation, credential, err := service.newSessionMutation(transactionContext, transaction, attempt.AccountID, attempt.PrincipalID, request.RequestID, requestDigest)
		if err != nil {
			return err
		}
		mutation.AttemptID, mutation.AttemptSequence = attempt.ID, attempt.Sequence
		storedSession, err := transaction.IssueSession(transactionContext, mutation)
		if err != nil {
			return err
		}
		response = iamv1.LoginResponse{
			Outcome:            iamv1.LoginAuthenticated,
			Session:            storedSession,
			Credential:         credential,
			MustChangePassword: attempt.MustChangePassword,
		}
		return nil
	})
	if err != nil {
		return iamv1.LoginResponse{}, err
	}
	if iamv1.ValidateLoginResponse(response) != nil {
		return iamv1.LoginResponse{}, ErrUnavailable
	}
	return response, nil
}

// This is a per-process memory/CPU bound, not a cluster-wide attempt counter.
// No queue is allocated, and business authorization uses no password slot.
func (service *Authority) acquirePasswordWork(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if service == nil || service.passwordWork == nil {
		return ErrUnavailable
	}
	select {
	case service.passwordWork <- struct{}{}:
		return nil
	default:
		return ErrOverloaded
	}
}

func (service *Authority) releasePasswordWork() { <-service.passwordWork }

func (service *Authority) verifyReservedPassword(ctx context.Context, password iamv1.Secret, attempt PasswordAttempt, admitted bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stored := dummyPasswordHash
	if admitted {
		stored = attempt.PasswordHash
	}
	// Reservation has committed and released every connection/lock before the
	// expensive verifier runs. Unknown, suppressed and inactive users use dummy.
	verified, err := service.passwords.Verify(password, stored)
	if err != nil {
		return ErrUnavailable
	}
	if !admitted {
		return ErrUnauthenticated
	}
	if verified {
		return nil
	}
	// Authentication rejection is an outcome AFTER a successful commit; using
	// ErrUnauthenticated as the callback error would roll back the failure.
	if err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		return tx.RejectPasswordAttempt(ctx, attempt)
	}); err != nil {
		return err
	}
	return ErrUnauthenticated
}

func (service *Authority) ListOwnSessions(ctx context.Context, credential iamv1.Secret, after string) (iamv1.SessionList, error) {
	if after != "" && iamv1.ValidatePageCursor(after) != nil {
		return iamv1.SessionList{}, ErrInvalidArgument
	}
	var result iamv1.SessionList
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Principal.Type != iamv1.PrincipalUser || subject.CredentialGeneration == 0 || subject.CredentialGeneration > 9007199254740991 {
			return ErrUnauthenticated
		}
		status, err := tx.BootstrapStatus(ctx)
		if err != nil || iamv1.ValidateBootstrapStatus(status) != nil || status.State != iamv1.BootstrapReady || service.cursors == nil {
			return ErrUnavailable
		}
		query := authority.DirectoryQuery{InstallationID: status.InstallationID,
			LoginSessions: &authority.LoginSessionDirectoryRevision{CredentialGeneration: subject.CredentialGeneration}}
		position := ""
		if after != "" {
			position, err = service.cursors.Decode(after, subject.Subject, query, now)
			if err != nil {
				return ErrInvalidArgument
			}
		}
		items, err := tx.ListOwnSessions(ctx, OwnSessionRead{AccountID: subject.Subject.Organization.ID,
			UserID: subject.Subject.Principal.ID, CurrentSessionID: subject.Subject.Session.ID, After: position})
		if err != nil {
			return err
		}
		if items == nil || len(items) > iamv1.DirectoryPageSize+1 {
			return ErrUnavailable
		}
		// Validate even the lookahead before deciding whether continuation exists.
		for i, item := range items {
			if iamv1.ValidateSession(item) != nil || item.AccountID != subject.Subject.Organization.ID ||
				item.PrincipalID != subject.Subject.Principal.ID || item.Status != iamv1.SessionActive ||
				item.IssuedAt.After(now) || !now.Before(item.ExpiresAt) || string(item.ID) <= position ||
				(i > 0 && item.ID <= items[i-1].ID) {
				return ErrUnavailable
			}
		}
		result = iamv1.SessionList{APIVersion: iamv1.APIVersion, Kind: "SessionList", AccountID: subject.Subject.Organization.ID,
			UserID: subject.Subject.Principal.ID, CurrentSessionID: subject.Subject.Session.ID, ObservedAt: now, Items: items}
		if len(items) > iamv1.DirectoryPageSize {
			result.Items = items[:iamv1.DirectoryPageSize]
			result.NextCursor, err = service.sealDirectoryPage(subject, query, string(result.Items[len(result.Items)-1].ID), now)
			if err != nil {
				return err
			}
		}
		if iamv1.ValidateSessionList(result) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return iamv1.SessionList{}, err
	}
	return result, nil
}

func (service *Authority) TouchCurrentSession(ctx context.Context, credential iamv1.Secret) (iamv1.SessionActivity, error) {
	var result iamv1.SessionActivity
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		subject, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		if subject.Subject.Principal.Type != iamv1.PrincipalUser || subject.CredentialGeneration == 0 || subject.CredentialGeneration > 9007199254740991 {
			return ErrUnauthenticated
		}
		result, err = tx.TouchSession(ctx, subject.Subject.Session)
		if err != nil {
			return err
		}
		if iamv1.ValidateSessionActivity(result) != nil || result.SessionID != subject.Subject.Session.ID ||
			result.AccountID != subject.Subject.Organization.ID || result.UserID != subject.Subject.Principal.ID ||
			!result.AbsoluteExpiresAt.Equal(subject.Subject.Session.ExpiresAt) {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return iamv1.SessionActivity{}, err
	}
	return result, nil
}

func (service *Authority) ServiceIdentity(
	ctx context.Context,
	credential iamv1.Secret,
) (iamv1.ServiceIdentity, error) {
	return service.serviceIdentity(ctx, credential, nil)
}

// VerifyServiceProfile is a readiness check for a product executable. It
// authenticates only the service and issues neither a permit nor a session.
func (service *Authority) VerifyServiceProfile(ctx context.Context, credential iamv1.Secret, expected iamv1.AuthorizationProfileReference) (iamv1.ServiceIdentity, error) {
	return service.serviceIdentity(ctx, credential, &expected)
}

func (service *Authority) serviceIdentity(ctx context.Context, credential iamv1.Secret, expected *iamv1.AuthorizationProfileReference) (iamv1.ServiceIdentity, error) {
	var identity iamv1.ServiceIdentity
	err := service.withinTransaction(ctx, func(transactionContext context.Context, transaction Transaction) error {
		binding, err := service.authenticateService(transactionContext, transaction, credential)
		if err != nil {
			return err
		}
		if expected != nil {
			profile, current, err := transaction.LookupCurrentAuthorizationProfile(transactionContext, *expected)
			if err != nil {
				return err
			}
			// Conceal whether a different service's reference exists. Archived
			// revisions are admissible for past evidence only.
			if !current || profile.CallingService != binding.Identity.Purpose {
				return ErrInvalidArgument
			}
		}
		identity = binding.Identity
		return nil
	})
	if err != nil {
		return iamv1.ServiceIdentity{}, err
	}
	return identity, nil
}

func (service *Authority) authenticateService(
	ctx context.Context,
	transaction Transaction,
	credential iamv1.Secret,
) (ServiceCredential, error) {
	lookupDigest, err := authority.LookupCredentialDigest(authority.CredentialService, credential)
	if err != nil {
		return ServiceCredential{}, ErrUnauthenticated
	}
	binding, found, err := transaction.LookupService(ctx, lookupDigest)
	if err != nil {
		return ServiceCredential{}, err
	}
	if !found {
		return ServiceCredential{}, ErrUnauthenticated
	}
	verified, err := authority.VerifyCredential(
		authority.CredentialService,
		string(binding.Identity.PrincipalID),
		credential,
		binding.VerificationDigest,
	)
	if err != nil {
		return ServiceCredential{}, ErrUnavailable
	}
	if !verified {
		return ServiceCredential{}, ErrUnauthenticated
	}
	if iamv1.ValidateServiceIdentity(binding.Identity) != nil {
		return ServiceCredential{}, ErrUnavailable
	}
	binding.LookupDigest = lookupDigest
	return binding, nil
}

func (service *Authority) authenticateSession(
	ctx context.Context,
	transaction Transaction,
	credential iamv1.Secret,
	now time.Time,
) (SessionCredential, error) {
	if err := service.checkTOTPCustody(ctx, transaction); err != nil {
		return SessionCredential{}, err
	}
	lookupDigest, err := authority.LookupCredentialDigest(authority.CredentialSession, credential)
	if err != nil {
		return SessionCredential{}, ErrUnauthenticated
	}
	binding, found, err := transaction.LookupSession(ctx, lookupDigest)
	if err != nil {
		return SessionCredential{}, err
	}
	if !found {
		return SessionCredential{}, ErrUnauthenticated
	}
	if err := authority.AuthenticateSession(
		binding.Subject.Session,
		binding.VerificationDigest,
		credential,
		now,
	); err != nil {
		if errors.Is(err, authority.ErrUnauthenticated) {
			return SessionCredential{}, ErrUnauthenticated
		}
		return SessionCredential{}, ErrUnavailable
	}
	if strings.HasPrefix(string(binding.Subject.Session.ID), "sso-") {
		store, ok := transaction.(federationTransaction)
		if !ok {
			return SessionCredential{}, ErrUnavailable
		}
		login, err := store.FederationLogin(ctx, binding.Subject)
		if err != nil {
			return SessionCredential{}, err
		}
		source, found := service.federationSource(binding.Subject.Organization.ID, login.ProviderID)
		if !found || source.Trust != login.Trust || source.Protocol != login.Protocol {
			return SessionCredential{}, ErrUnauthenticated
		}
		binding.Federation = &login
	}
	if err := service.resolveSubjectInstallation(ctx, transaction, &binding.Subject); err != nil {
		return SessionCredential{}, err
	}
	return binding, nil
}

func (service *Authority) resolveSubjectInstallation(ctx context.Context, transaction Transaction, subject *authority.SubjectContext) error {
	subject.InstallationID = ""
	for _, policy := range subject.Policies {
		if policy.Attachment.Scope == iamv1.AuthorityScopeTenant {
			continue
		}
		status, err := transaction.BootstrapStatus(ctx)
		if err != nil || iamv1.ValidateBootstrapStatus(status) != nil ||
			status.State != iamv1.BootstrapReady || status.AccountID != subject.Organization.ID {
			return ErrUnavailable
		}
		subject.InstallationID = status.InstallationID
		break
	}
	return nil
}
