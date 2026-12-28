package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/api/contractjson"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

const authorizationDecisionContractVersion = 7

type transaction struct {
	tx                       pgx.Tx
	startedAt                time.Time
	currentProfiles          []iamv1.AuthorizationProfile
	currentProfilesByProduct map[iamv1.ProductID]iamv1.AuthorizationProfile
	archivedProfiles         map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile
}

const maxCurrentAuthorizationProfileBytes = 4 * 1024 * 1024

// Only the executable's declarations are fixed. Each transaction still
// locks and verifies every database head, including installed products.
var sourceDeclarations = func() map[iamv1.ProductID]string {
	profiles := iamv1.AllAuthorizationProfiles()
	result := make(map[iamv1.ProductID]string, len(profiles))
	for _, profile := range profiles {
		canonical, _, err := iamv1.CanonicalizeAuthorizationProfile(profile)
		if err != nil {
			panic("invalid built-in IAM authorization profile")
		}
		result[profile.Product] = canonical
	}
	return result
}()

// Only consumers of the full directory need a mutable copy of every profile.
func (value *transaction) CurrentAuthorizationProfiles(ctx context.Context) ([]iamv1.AuthorizationProfile, error) {
	if err := value.CheckCurrentAuthorizationProfiles(ctx); err != nil {
		return nil, err
	}
	return cloneAuthorizationProfiles(value.currentProfiles), nil
}

// CheckCurrentAuthorizationProfiles validates the complete installation
// registry and retains share locks on the selected heads for this transaction.
// Executable declarations must match exactly. Never reuse a database head
// or an authorization across transactions.
func (value *transaction) CheckCurrentAuthorizationProfiles(ctx context.Context) error {
	if value.currentProfiles != nil {
		return nil
	}
	required := len(sourceDeclarations)
	rows, err := value.tx.Query(ctx, "SELECT * FROM iam.current_authorization_profiles()")
	if err != nil {
		return mapDatabaseError("read IAM current product registrations", err)
	}
	defer rows.Close()
	profiles := make([]iamv1.AuthorizationProfile, 0, required)
	byProduct := make(map[iamv1.ProductID]iamv1.AuthorizationProfile, required)
	var previous iamv1.ProductID
	totalBytes := 0
	for rows.Next() {
		var reference iamv1.AuthorizationProfileReference
		var canonical string
		if rows.Scan(&reference.Product, &reference.Revision, &canonical, &reference.ContentDigest) != nil {
			return identityaccess.ErrUnavailable
		}
		if len(profiles) == iamv1.MaxAuthorizationProfileRegistryItems || reference.Product <= previous {
			return identityaccess.ErrUnavailable
		}
		totalBytes += len(canonical)
		if totalBytes > maxCurrentAuthorizationProfileBytes {
			return identityaccess.ErrUnavailable
		}
		profile, err := iamv1.DecodeCanonicalAuthorizationProfile(canonical, reference)
		if err != nil {
			return identityaccess.ErrUnavailable
		}
		if baseline, found := sourceDeclarations[profile.Product]; found {
			// The decoder checked the full reference. Strict product order
			// above prevents a duplicate from satisfying a missing baseline.
			if baseline != canonical {
				return identityaccess.ErrUnavailable
			}
			required--
		} else if iamv1.CheckTenantProductAuthorizationProfile(profile) != nil {
			// A malformed owner write must not turn a future or corrupt
			// installation/probe declaration into runtime platform authority.
			return identityaccess.ErrUnavailable
		}
		profiles = append(profiles, profile)
		byProduct[profile.Product] = profile
		previous = profile.Product
	}
	if err := rows.Err(); err != nil {
		return mapDatabaseError("read IAM current product registrations", err)
	}
	if len(profiles) == 0 || required != 0 {
		return identityaccess.ErrUnavailable
	}
	value.currentProfiles = profiles
	value.currentProfilesByProduct = byProduct
	return nil
}

func (value *transaction) LookupCurrentAuthorizationProfile(ctx context.Context, reference iamv1.AuthorizationProfileReference) (iamv1.AuthorizationProfile, bool, error) {
	if err := value.CheckCurrentAuthorizationProfiles(ctx); err != nil {
		return iamv1.AuthorizationProfile{}, false, err
	}
	profile, found := value.currentProfilesByProduct[reference.Product]
	if !found || iamv1.CheckAuthorizationProfileReference(profile, reference) != nil {
		return iamv1.AuthorizationProfile{}, false, nil
	}
	return iamv1.CloneAuthorizationProfile(profile), true, nil
}

func cloneAuthorizationProfiles(values []iamv1.AuthorizationProfile) []iamv1.AuthorizationProfile {
	result := make([]iamv1.AuthorizationProfile, len(values))
	for index, profile := range values {
		result[index] = iamv1.CloneAuthorizationProfile(profile)
	}
	return result
}

// Historical resolution does not read or validate the current head. A changed
// release cannot make committed evidence disappear or choose a newer meaning.
func (value *transaction) LookupAuthorizationProfile(ctx context.Context, reference iamv1.AuthorizationProfileReference) (iamv1.AuthorizationProfile, bool, error) {
	profiles, found, err := value.lookupPolicyProfiles(ctx, []iamv1.AuthorizationProfileReference{reference})
	if err != nil || !found {
		return iamv1.AuthorizationProfile{}, false, err
	}
	return profiles[0], true, nil
}

// A policy may name several immutable product revisions. Pipeline the missing
// lookups in declaration order, retaining each full tuple and its independent
// byte check. This does not select a newer revision or load unrelated heads.
func (value *transaction) lookupPolicyProfiles(ctx context.Context, references []iamv1.AuthorizationProfileReference) ([]iamv1.AuthorizationProfile, bool, error) {
	if len(references) > iamv1.MaxPolicyCompilationProfiles {
		return nil, false, identityaccess.ErrUnavailable
	}
	profiles := make([]iamv1.AuthorizationProfile, len(references))
	var pending []int
	var batch pgx.Batch
	for i, ref := range references {
		if iamv1.ValidateID("product", string(ref.Product)) != nil || ref.Revision == 0 || ref.Revision > 9007199254740991 ||
			iamv1.ValidateDigest("contentDigest", ref.ContentDigest) != nil {
			return nil, false, identityaccess.ErrInvalidArgument
		}
		// The current head is useful only when already locked and identical.
		if profile, ok := value.currentProfilesByProduct[ref.Product]; ok && iamv1.CheckAuthorizationProfileReference(profile, ref) == nil {
			profiles[i] = iamv1.CloneAuthorizationProfile(profile)
		} else if profile, ok := value.archivedProfiles[ref]; ok {
			profiles[i] = iamv1.CloneAuthorizationProfile(profile)
		} else {
			pending = append(pending, i)
			batch.Queue("SELECT * FROM iam.lookup_authorization_profile($1,$2,$3)", ref.Product, ref.Revision, ref.ContentDigest)
		}
	}
	if len(pending) == 0 {
		return profiles, true, nil
	}
	results := value.tx.SendBatch(ctx, &batch)
	defer results.Close()
	for _, i := range pending {
		var actual iamv1.AuthorizationProfileReference
		var canonical string
		err := results.QueryRow().Scan(&actual.Product, &actual.Revision, &canonical, &actual.ContentDigest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, mapDatabaseError("read IAM immutable product registration", err)
		}
		if actual != references[i] {
			return nil, false, identityaccess.ErrUnavailable
		}
		profiles[i], err = iamv1.DecodeCanonicalAuthorizationProfile(canonical, actual)
		if err != nil {
			return nil, false, identityaccess.ErrUnavailable
		}
	}
	if err := results.Close(); err != nil {
		return nil, false, mapDatabaseError("finish IAM immutable product registration read", err)
	}
	if value.archivedProfiles == nil {
		value.archivedProfiles = make(map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile)
	}
	for _, i := range pending {
		value.archivedProfiles[references[i]] = iamv1.CloneAuthorizationProfile(profiles[i])
	}
	return profiles, true, nil
}

// This is only the private storage projection of the existing version. Raw
// canonical bytes never leave this adapter or become authorization evidence.
type storedPolicyVersion struct {
	Value     *iamv1.PolicyVersion `json:"value"`
	Canonical string               `json:"canonical"`
}

const maxStoredPolicyVersionBytes = 3*iamv1.MaxPolicyCompilationBytes + 8192

func (value *transaction) resolvePolicyVersion(ctx context.Context, stored storedPolicyVersion) (iamv1.PolicyVersion, []iamv1.AuthorizationProfile, error) {
	if stored.Value == nil || stored.Canonical == "" || int64(len(stored.Canonical)) > iamv1.MaxPolicyCompilationBytes {
		return iamv1.PolicyVersion{}, nil, identityaccess.ErrUnavailable
	}
	version := *stored.Value
	canonical, err := iamv1.CanonicalizePolicyVersion(version)
	if err != nil || canonical != stored.Canonical {
		return iamv1.PolicyVersion{}, nil, identityaccess.ErrUnavailable
	}
	var references []iamv1.AuthorizationProfileReference
	if version.ContractVersion == iamv1.PolicyVersionLegacyContract {
		// Unknown legacy content remains management/history-readable, never a
		// current permit. Known SYSTEM content requires its exact ceiling.
		references, _ = authority.LegacySystemPolicyReferences(version)
	} else {
		references = version.Compilation.Profiles
	}
	profiles, found, err := value.lookupPolicyProfiles(ctx, references)
	if err != nil || !found {
		return iamv1.PolicyVersion{}, nil, identityaccess.ErrUnavailable
	}
	if version.ContractVersion == iamv1.PolicyVersionLegacyContract {
		return version, profiles, nil
	}
	canonical, digest, err := iamv1.CanonicalizePolicyCompilation(version.Document, *version.Compilation, profiles)
	if err != nil || canonical != stored.Canonical || digest != version.ContentDigest {
		return iamv1.PolicyVersion{}, nil, identityaccess.ErrUnavailable
	}
	return version, profiles, nil
}

func (value *transaction) TransactionTime(ctx context.Context) (time.Time, error) {
	if value == nil || value.tx == nil {
		return time.Time{}, identityaccess.ErrUnavailable
	}
	if !value.startedAt.IsZero() {
		if err := ctx.Err(); err != nil {
			return time.Time{}, err
		}
		return value.startedAt.UTC(), nil
	}
	var databaseTime time.Time
	if err := value.tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&databaseTime); err != nil {
		return time.Time{}, mapDatabaseError("read IAM transaction time", err)
	}
	return databaseTime.UTC(), nil
}

func (value *transaction) BootstrapStatus(
	ctx context.Context,
) (iamv1.BootstrapStatus, error) {
	var (
		state          string
		installationID *string
		organizationID *string
		contentDigest  *string
		appliedAt      *time.Time
	)
	if err := value.tx.QueryRow(ctx, "SELECT * FROM iam.bootstrap_status()").Scan(
		&state,
		&installationID,
		&organizationID,
		&contentDigest,
		&appliedAt,
	); err != nil {
		return iamv1.BootstrapStatus{}, mapDatabaseError("read IAM bootstrap status", err)
	}
	status := iamv1.BootstrapStatus{
		APIVersion: iamv1.APIVersion,
		Kind:       "BootstrapStatus",
		State:      iamv1.BootstrapState(state),
	}
	if installationID != nil {
		status.InstallationID = *installationID
	}
	if organizationID != nil {
		status.AccountID = iamv1.AccountID(*organizationID)
	}
	if contentDigest != nil {
		status.ContentDigest = *contentDigest
	}
	if appliedAt != nil {
		converted := appliedAt.UTC()
		status.AppliedAt = &converted
	}
	if iamv1.ValidateBootstrapStatus(status) != nil {
		return iamv1.BootstrapStatus{}, identityaccess.ErrUnavailable
	}
	return status, nil
}

func (value *transaction) ApplyBootstrap(
	ctx context.Context,
	mutation identityaccess.BootstrapMutation,
) (authority.BootstrapOutcome, error) {
	services, err := json.Marshal(mutation.Services)
	if err != nil {
		return "", identityaccess.ErrUnavailable
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return "", identityaccess.ErrUnavailable
	}
	var outcome string
	err = value.tx.QueryRow(
		ctx,
		`SELECT iam.apply_bootstrap(
			$1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb
		)`,
		mutation.InstallationID,
		mutation.ContentDigest,
		string(mutation.Organization.ID),
		mutation.Organization.DisplayName,
		string(mutation.Administrator.ID),
		mutation.Administrator.LoginName,
		mutation.Administrator.DisplayName,
		string(mutation.Administrator.PasswordHash),
		services,
		event,
	).Scan(&outcome)
	clear(services)
	clear(event)
	if err != nil {
		return "", mapDatabaseError("apply IAM bootstrap", err)
	}
	switch outcome {
	case "APPLIED":
		return authority.BootstrapApply, nil
	case "EQUAL_REPLAY":
		return authority.BootstrapEqualReplay, nil
	default:
		return "", identityaccess.ErrUnavailable
	}
}

func (value *transaction) ReservePasswordAttempt(ctx context.Context, request identityaccess.PasswordAttemptRequest) (identityaccess.PasswordAttempt, bool, error) {
	if iamv1.ValidateID("attemptId", request.ID) != nil {
		return identityaccess.PasswordAttempt{}, false, identityaccess.ErrInvalidArgument
	}
	var login, tenant, user, session any
	if request.LoginName != "" {
		if request.AccountID != "" || request.UserID != "" || request.SessionID != "" || request.Purpose != identityaccess.PasswordAttemptLogin || request.IntentDigest != "" {
			return identityaccess.PasswordAttempt{}, false, identityaccess.ErrInvalidArgument
		}
		login = request.LoginName
	} else {
		if iamv1.ValidateID("accountId", string(request.AccountID)) != nil ||
			iamv1.ValidateID("userId", string(request.UserID)) != nil || iamv1.ValidateID("sessionId", string(request.SessionID)) != nil ||
			!((request.Purpose == identityaccess.PasswordAttemptChange && request.IntentDigest == "") ||
				((request.Purpose == identityaccess.PasswordAttemptNotificationContact || request.Purpose == identityaccess.PasswordAttemptTOTPEnrollment || request.Purpose == identityaccess.PasswordAttemptStepUp) && iamv1.ValidateDigest("intentDigest", request.IntentDigest) == nil)) {
			return identityaccess.PasswordAttempt{}, false, identityaccess.ErrInvalidArgument
		}
		tenant, user, session = request.AccountID, request.UserID, request.SessionID
	}
	result := identityaccess.PasswordAttempt{ID: request.ID, SessionID: request.SessionID, Purpose: request.Purpose, IntentDigest: request.IntentDigest}
	var stored string
	var history []string
	var historyDigest *string
	var settings []byte
	var settingsVersion *uint64
	var intent any
	if request.IntentDigest != "" {
		intent = request.IntentDigest
	}
	err := value.tx.QueryRow(ctx, "SELECT * FROM iam.reserve_password_attempt($1,$2,$3,$4,$5,$6,$7)",
		login, tenant, user, session, request.ID, request.Purpose, intent).Scan(&result.AccountID, &result.PrincipalID, &stored,
		&result.MustChangePassword, &result.CredentialGeneration, &result.Sequence, &result.ExpiresAt, &history, &historyDigest, &settings, &settingsVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return identityaccess.PasswordAttempt{}, false, nil
	}
	if err != nil {
		return identityaccess.PasswordAttempt{}, false, mapDatabaseError("reserve IAM password attempt", err)
	}
	if result.CredentialGeneration == 0 || result.Sequence == 0 || stored == "" || result.ExpiresAt.IsZero() {
		return identityaccess.PasswordAttempt{}, false, identityaccess.ErrUnavailable
	}
	result.PasswordHash, result.ExpiresAt = authority.PasswordHash(stored), result.ExpiresAt.UTC()
	if request.Purpose == identityaccess.PasswordAttemptChange {
		if historyDigest == nil || settingsVersion == nil || *settingsVersion == 0 || *settingsVersion > 9007199254740991 ||
			json.Unmarshal(settings, &result.PasswordSettings) != nil {
			return identityaccess.PasswordAttempt{}, false, identityaccess.ErrUnavailable
		}
		result.PasswordHistory, err = passwordHistoryMaterial(history, *historyDigest)
		if err != nil {
			return identityaccess.PasswordAttempt{}, false, err
		}
		result.HistoryDigest = *historyDigest
		result.SettingsVersion = *settingsVersion
	} else if history != nil || historyDigest != nil || settings != nil || settingsVersion != nil {
		return identityaccess.PasswordAttempt{}, false, identityaccess.ErrUnavailable
	}
	return result, true, nil
}

func passwordHistoryMaterial(hashes []string, commitment string) ([]authority.PasswordHash, error) {
	if hashes == nil || len(hashes) > 24 || iamv1.ValidateDigest("historyDigest", commitment) != nil {
		return nil, identityaccess.ErrUnavailable
	}
	history := make([]authority.PasswordHash, len(hashes))
	for i, hash := range hashes {
		if len(hash) > 512 || !strings.HasPrefix(hash, "$matrix-iam-v1$argon2id$v=19$") {
			return nil, identityaccess.ErrUnavailable
		}
		history[i] = authority.PasswordHash(hash)
	}
	return history, nil
}

func (value *transaction) RejectPasswordAttempt(ctx context.Context, attempt identityaccess.PasswordAttempt) error {
	_, err := value.tx.Exec(ctx, "SELECT iam.reject_password_attempt($1,$2,$3,$4)",
		attempt.AccountID, attempt.PrincipalID, attempt.ID, attempt.Sequence)
	return mapDatabaseError("reject IAM password attempt", err)
}

func (value *transaction) IssueSession(
	ctx context.Context,
	mutation identityaccess.SessionMutation,
) (iamv1.Session, error) {
	if iamv1.ValidateSession(mutation.Session) != nil ||
		iamv1.ValidateID("attemptId", mutation.AttemptID) != nil || mutation.AttemptSequence == 0 ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		return iamv1.Session{}, identityaccess.ErrInvalidArgument
	}
	lifetime := mutation.Session.ExpiresAt.Sub(mutation.Session.IssuedAt)
	if lifetime%time.Second != 0 {
		return iamv1.Session{}, identityaccess.ErrInvalidArgument
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.Session{}, identityaccess.ErrUnavailable
	}
	var issuedAt, expiresAt time.Time
	err = value.tx.QueryRow(
		ctx,
		`SELECT * FROM iam.issue_session(
			$1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9
		)`,
		string(mutation.Session.ID),
		string(mutation.Session.AccountID),
		string(mutation.Session.PrincipalID),
		mutation.LookupDigest,
		mutation.VerificationDigest,
		int(lifetime/time.Second),
		event,
		mutation.AttemptID,
		mutation.AttemptSequence,
	).Scan(&issuedAt, &expiresAt)
	clear(event)
	if err != nil {
		return iamv1.Session{}, mapSubjectDatabaseError("issue IAM session", err)
	}
	stored := mutation.Session
	stored.IssuedAt = issuedAt.UTC()
	stored.ExpiresAt = expiresAt.UTC()
	if stored.IssuedAt != mutation.Session.IssuedAt ||
		stored.ExpiresAt.After(mutation.Session.ExpiresAt) ||
		iamv1.ValidateSession(stored) != nil {
		return iamv1.Session{}, identityaccess.ErrUnavailable
	}
	return stored, nil
}

func (value *transaction) LookupSession(
	ctx context.Context,
	lookupDigest string,
) (identityaccess.SessionCredential, bool, error) {
	var (
		organizationID, organizationDisplayName, organizationStatus string
		organizationVersion                                         uint64
		organizationCreatedAt, organizationUpdatedAt                time.Time
		principalID, principalType                                  string
		principalLoginName                                          *string
		principalDisplayName, principalStatus                       string
		principalMustChange                                         bool
		principalVersion                                            uint64
		principalCreatedAt, principalUpdatedAt                      time.Time
		sessionID, sessionStatus                                    string
		sessionIssuedAt, sessionExpiresAt                           time.Time
		sessionRevokedAt                                            *time.Time
		verificationDigest                                          string
		policies                                                    []byte
		boundary                                                    []byte
		credentialGeneration                                        uint64
	)
	err := value.tx.QueryRow(ctx, "SELECT * FROM iam.lookup_session($1)", lookupDigest).Scan(
		&organizationID,
		&organizationDisplayName,
		&organizationStatus,
		&organizationVersion,
		&organizationCreatedAt,
		&organizationUpdatedAt,
		&principalID,
		&principalType,
		&principalLoginName,
		&principalDisplayName,
		&principalStatus,
		&principalMustChange,
		&principalVersion,
		&principalCreatedAt,
		&principalUpdatedAt,
		&sessionID,
		&sessionStatus,
		&sessionIssuedAt,
		&sessionExpiresAt,
		&sessionRevokedAt,
		&verificationDigest,
		&policies,
		&boundary,
		&credentialGeneration,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return identityaccess.SessionCredential{}, false, nil
	}
	if err != nil {
		return identityaccess.SessionCredential{}, false, mapDatabaseError("lookup IAM session", err)
	}
	loginName := ""
	if principalLoginName != nil {
		loginName = *principalLoginName
	}
	var revokedAt *time.Time
	if sessionRevokedAt != nil {
		converted := sessionRevokedAt.UTC()
		revokedAt = &converted
	}
	subject := authority.SubjectContext{
		Organization: iamv1.Organization{
			APIVersion:      iamv1.APIVersion,
			Kind:            "Organization",
			ID:              iamv1.AccountID(organizationID),
			DisplayName:     organizationDisplayName,
			Status:          iamv1.AccountStatus(organizationStatus),
			ResourceVersion: organizationVersion,
			CreatedAt:       organizationCreatedAt.UTC(),
			UpdatedAt:       organizationUpdatedAt.UTC(),
		},
		Principal: iamv1.Principal{
			APIVersion:         iamv1.APIVersion,
			Kind:               "Principal",
			ID:                 iamv1.PrincipalID(principalID),
			AccountID:          iamv1.AccountID(organizationID),
			Type:               iamv1.PrincipalType(principalType),
			LoginName:          loginName,
			DisplayName:        principalDisplayName,
			Status:             iamv1.PrincipalStatus(principalStatus),
			MustChangePassword: principalMustChange,
			ResourceVersion:    principalVersion,
			CreatedAt:          principalCreatedAt.UTC(),
			UpdatedAt:          principalUpdatedAt.UTC(),
		},
		Session: iamv1.Session{
			APIVersion:  iamv1.APIVersion,
			Kind:        "Session",
			ID:          iamv1.SessionID(sessionID),
			AccountID:   iamv1.AccountID(organizationID),
			PrincipalID: iamv1.PrincipalID(principalID),
			Status:      iamv1.SessionStatus(sessionStatus),
			IssuedAt:    sessionIssuedAt.UTC(),
			ExpiresAt:   sessionExpiresAt.UTC(),
			RevokedAt:   revokedAt,
		},
	}
	subject.Policies, err = value.decodeAttachedPolicies(ctx, policies)
	if err != nil {
		return identityaccess.SessionCredential{}, false, err
	}
	defer clear(boundary)
	subject.Boundary, err = value.decodeUserBoundary(ctx, boundary, subject.Organization.ID, subject.Principal.ID, subject.Principal.ResourceVersion)
	if err != nil {
		return identityaccess.SessionCredential{}, false, err
	}
	if iamv1.ValidateOrganization(subject.Organization) != nil ||
		iamv1.ValidatePrincipal(subject.Principal) != nil ||
		iamv1.ValidateSession(subject.Session) != nil || credentialGeneration == 0 || credentialGeneration > 9007199254740991 {
		return identityaccess.SessionCredential{}, false, identityaccess.ErrUnavailable
	}
	return identityaccess.SessionCredential{
		Subject:              subject,
		VerificationDigest:   verificationDigest,
		CredentialGeneration: credentialGeneration,
	}, true, nil
}

func (value *transaction) ListOwnSessions(ctx context.Context, read identityaccess.OwnSessionRead) ([]iamv1.Session, error) {
	if iamv1.ValidateID("accountId", string(read.AccountID)) != nil || iamv1.ValidateID("userId", string(read.UserID)) != nil ||
		iamv1.ValidateID("currentSessionId", string(read.CurrentSessionID)) != nil || (read.After != "" && iamv1.ValidateID("after", read.After) != nil) {
		return nil, identityaccess.ErrInvalidArgument
	}
	rows, err := value.tx.Query(ctx, "SELECT * FROM iam.list_own_sessions($1,$2,$3,$4)", string(read.AccountID), string(read.UserID), string(read.CurrentSessionID), read.After)
	if err != nil {
		return nil, mapSubjectDatabaseError("list own IAM sessions", err)
	}
	defer rows.Close()
	items := make([]iamv1.Session, 0, iamv1.DirectoryPageSize+1)
	for rows.Next() {
		item := iamv1.Session{APIVersion: iamv1.APIVersion, Kind: "Session", AccountID: read.AccountID, PrincipalID: read.UserID}
		if err := rows.Scan(&item.ID, &item.Status, &item.IssuedAt, &item.ExpiresAt); err != nil {
			return nil, mapDatabaseError("decode own IAM session", err)
		}
		item.IssuedAt, item.ExpiresAt = item.IssuedAt.UTC(), item.ExpiresAt.UTC()
		if iamv1.ValidateSession(item) != nil || len(items) >= iamv1.DirectoryPageSize+1 {
			return nil, identityaccess.ErrUnavailable
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSubjectDatabaseError("list own IAM sessions", err)
	}
	return items, nil
}

func (value *transaction) TouchSession(ctx context.Context, session iamv1.Session) (iamv1.SessionActivity, error) {
	if iamv1.ValidateSession(session) != nil || session.Status != iamv1.SessionActive || session.RevokedAt != nil {
		return iamv1.SessionActivity{}, identityaccess.ErrInvalidArgument
	}
	result := iamv1.SessionActivity{APIVersion: iamv1.APIVersion, Kind: "SessionActivity", SessionID: session.ID,
		AccountID: session.AccountID, UserID: session.PrincipalID, AbsoluteExpiresAt: session.ExpiresAt}
	if err := value.tx.QueryRow(ctx, "SELECT * FROM iam.touch_session($1,$2,$3)", session.AccountID, session.PrincipalID, session.ID).
		Scan(&result.LastActivityAt, &result.IdleExpiresAt, &result.AbsoluteExpiresAt); err != nil {
		return iamv1.SessionActivity{}, mapSubjectDatabaseError("touch IAM session", err)
	}
	result.LastActivityAt = result.LastActivityAt.UTC()
	result.IdleExpiresAt = result.IdleExpiresAt.UTC()
	result.AbsoluteExpiresAt = result.AbsoluteExpiresAt.UTC()
	if iamv1.ValidateSessionActivity(result) != nil || result.AbsoluteExpiresAt.After(session.ExpiresAt) {
		return iamv1.SessionActivity{}, identityaccess.ErrUnavailable
	}
	return result, nil
}

// The same boundary decoder protects USER authentication carriers; a key must
// not acquire a second policy representation or fabricated login Session.
func (value *transaction) decodeUserBoundary(ctx context.Context, boundary []byte, account iamv1.AccountID, user iamv1.PrincipalID, userVersion uint64) (*authority.ResolvedUserBoundary, error) {
	var storedBoundary struct {
		State               string               `json:"state"`
		AccountID           iamv1.AccountID      `json:"accountId"`
		UserID              iamv1.PrincipalID    `json:"userId"`
		UserResourceVersion uint64               `json:"userResourceVersion"`
		BoundaryID          string               `json:"boundaryId,omitempty"`
		ResourceVersion     uint64               `json:"resourceVersion,omitempty"`
		Policy              *iamv1.Policy        `json:"policy,omitempty"`
		Version             *storedPolicyVersion `json:"version,omitempty"`
	}
	if contractjson.DecodeObjectBytes(boundary, maxStoredPolicyVersionBytes+4096, &storedBoundary) != nil {
		return nil, identityaccess.ErrUnavailable
	}
	resolved := authority.ResolvedUserBoundary{State: storedBoundary.State, AccountID: storedBoundary.AccountID,
		UserID: storedBoundary.UserID, UserResourceVersion: storedBoundary.UserResourceVersion,
		BoundaryID: storedBoundary.BoundaryID, ResourceVersion: storedBoundary.ResourceVersion, Policy: storedBoundary.Policy}
	if storedBoundary.Version != nil {
		version, profiles, err := value.resolvePolicyVersion(ctx, *storedBoundary.Version)
		if err != nil {
			return nil, err
		}
		resolved.Version, resolved.Profiles = &version, profiles
	}
	if resolved.Policy != nil {
		resolved.Policy.CreatedAt, resolved.Policy.UpdatedAt = resolved.Policy.CreatedAt.UTC(), resolved.Policy.UpdatedAt.UTC()
	}
	if authority.ValidateUserBoundary(&resolved, account, user, userVersion) != nil {
		return nil, identityaccess.ErrUnavailable
	}
	return &resolved, nil
}

func (value *transaction) LookupService(
	ctx context.Context,
	lookupDigest string,
) (identityaccess.ServiceCredential, bool, error) {
	var organizationID, principalID, purpose, verificationDigest, installationID string
	err := value.tx.QueryRow(ctx, "SELECT * FROM iam.lookup_service($1)", lookupDigest).Scan(
		&organizationID,
		&principalID,
		&purpose,
		&verificationDigest,
		&installationID,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return identityaccess.ServiceCredential{}, false, nil
	}
	if err != nil {
		return identityaccess.ServiceCredential{}, false, mapDatabaseError("lookup IAM service", err)
	}
	identity := iamv1.ServiceIdentity{
		APIVersion:     iamv1.APIVersion,
		Kind:           "ServiceIdentity",
		InstallationID: installationID,
		AccountID:      iamv1.AccountID(organizationID),
		PrincipalID:    iamv1.PrincipalID(principalID),
		Purpose:        iamv1.ServicePurpose(purpose),
	}
	if iamv1.ValidateServiceIdentity(identity) != nil {
		return identityaccess.ServiceCredential{}, false, identityaccess.ErrUnavailable
	}
	return identityaccess.ServiceCredential{
		Identity:           identity,
		VerificationDigest: verificationDigest,
	}, true, nil
}

func (value *transaction) ReadProjectReview(ctx context.Context, caller iamv1.ServiceIdentity, viewer identityaccess.AccountRead, q iamv1.VerifyProjectReviewRequest) (authority.ProjectReviewer, error) {
	reviewer := authority.ProjectReviewer{AccountID: viewer.AccountID}
	var version uint64
	var policies, boundary []byte
	err := value.tx.QueryRow(ctx, `SELECT * FROM iam.read_project_review($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		caller.AccountID, caller.PrincipalID, caller.InstallationID, viewer.AccountID, viewer.ActorPrincipalID, viewer.ActorSessionID, viewer.DecisionID, q.ProjectID, q.ExecuteDecisionID, q.ReviewDecisionID).Scan(&reviewer.ID, &version, &policies, &boundary)
	if errors.Is(err, pgx.ErrNoRows) {
		return authority.ProjectReviewer{}, identityaccess.ErrForbidden
	}
	if err != nil {
		return authority.ProjectReviewer{}, mapDatabaseError("read project review", err)
	}
	defer clear(boundary)
	reviewer.Policies, err = value.decodeAttachedPolicies(ctx, policies)
	if err != nil {
		return authority.ProjectReviewer{}, err
	}
	reviewer.Boundary, err = value.decodeUserBoundary(ctx, boundary, viewer.AccountID, reviewer.ID, version)
	if err != nil {
		return authority.ProjectReviewer{}, err
	}
	return reviewer, nil
}

func (value *transaction) ReadProjectActors(ctx context.Context, caller iamv1.ServiceIdentity, viewer identityaccess.AccountRead, project string, decisions []string) ([]iamv1.ProjectActor, error) {
	rows, err := value.tx.Query(ctx, `SELECT * FROM iam.read_project_actors($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		caller.AccountID, caller.PrincipalID, caller.InstallationID, viewer.AccountID, viewer.ActorPrincipalID, viewer.ActorSessionID, viewer.DecisionID, project, decisions)
	if err != nil {
		return nil, mapDatabaseError("read project actors", err)
	}
	actors, err := pgx.CollectRows(rows, pgx.RowToStructByPos[iamv1.ProjectActor])
	if err != nil {
		return nil, mapDatabaseError("read project actors", err)
	}
	return actors, nil
}

func (value *transaction) ReadAuditEvidence(
	ctx context.Context,
	identity iamv1.ServiceIdentity,
	event auditv1.Event,
) (identityaccess.AuditEvidence, bool, error) {
	if iamv1.ValidateServiceIdentity(identity) != nil || auditv1.ValidateEvent(event) != nil {
		return identityaccess.AuditEvidence{}, false, identityaccess.ErrInvalidArgument
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return identityaccess.AuditEvidence{}, false, identityaccess.ErrInvalidArgument
	}
	defer clear(encoded)
	var result identityaccess.AuditEvidence
	var storedEvent, decision []byte
	var verifier *string
	var decisionContract *int
	err = value.tx.QueryRow(ctx, "SELECT * FROM iam.read_audit_evidence($1,$2,$3,$4,$5::jsonb)",
		identity.AccountID, identity.PrincipalID, identity.Purpose, identity.InstallationID, encoded,
	).Scan(&result.InstallationID, &storedEvent, &decision, &verifier, &decisionContract)
	if errors.Is(err, pgx.ErrNoRows) {
		return identityaccess.AuditEvidence{}, false, nil
	}
	if err != nil {
		return identityaccess.AuditEvidence{}, false, mapDatabaseError("read historical IAM Audit evidence", err)
	}
	if len(storedEvent) == 0 {
		if len(decision) != 0 || decisionContract != nil {
			return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
		}
		result.ScopeOnly = true
	} else {
		if iamv1.DecodeRequest(bytes.NewReader(storedEvent), &result.Event) != nil {
			return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
		}
		result.Event.OccurredAt = result.Event.OccurredAt.UTC()
	}
	if len(decision) > 0 {
		var decoded iamv1.AuthorizationDecision
		if decisionContract == nil || iamv1.DecodeRequest(bytes.NewReader(decision), &decoded) != nil {
			return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
		}
		decoded.DecidedAt = decoded.DecidedAt.UTC()
		result.Decision, result.DecisionContractVersion = &decoded, *decisionContract
		switch *decisionContract {
		case 1:
			if iamv1.ValidateLegacyAuthorizationDecision(decoded) != nil {
				return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
			}
		case 2, 3, 4, 5, 6, 7:
			if decoded.Subject != nil && ((*decisionContract == 2 && decoded.Subject.Type == iamv1.SubjectRole) ||
				(*decisionContract < 4 && decoded.Subject.AccessKeyID != "")) {
				return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
			}
			if decoded.Profile == nil {
				return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
			}
			profile, found, err := value.LookupAuthorizationProfile(ctx, *decoded.Profile)
			if err != nil || !found || iamv1.ValidateAuthorizationDecisionForProfile(decoded, profile) != nil {
				return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
			}
			result.DecisionProfile = &profile
		default:
			return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
		}
	} else if decisionContract != nil {
		return identityaccess.AuditEvidence{}, false, identityaccess.ErrUnavailable
	}
	if verifier != nil {
		result.VerifierPrincipalID = iamv1.PrincipalID(*verifier)
	}
	return result, true, nil
}

func (value *transaction) LookupServicePolicies(
	ctx context.Context,
	organizationID iamv1.AccountID,
	principalID iamv1.PrincipalID,
) ([]authority.AttachedPolicy, error) {
	if iamv1.ValidateID("organizationId", string(organizationID)) != nil ||
		iamv1.ValidateID("principalId", string(principalID)) != nil {
		return nil, identityaccess.ErrInvalidArgument
	}
	var stored []byte
	err := value.tx.QueryRow(
		ctx,
		"SELECT * FROM iam.lookup_service_policies($1, $2)",
		string(organizationID),
		string(principalID),
	).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identityaccess.ErrUnavailable
	}
	if err != nil {
		return nil, mapDatabaseError("lookup IAM service policies", err)
	}
	return value.decodeAttachedPolicies(ctx, stored)
}

func (value *transaction) decodeAttachedPolicies(ctx context.Context, encoded []byte) ([]authority.AttachedPolicy, error) {
	// The SQL projection returns at most budget+1 records, so excess authority
	// fails closed instead of silently discarding a later Deny.
	const maxSnapshotBytes = (maxStoredPolicyVersionBytes + 4096) * authority.MaxEvaluationPolicies
	if int64(len(encoded)) > maxSnapshotBytes {
		return nil, identityaccess.ErrUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var stored []json.RawMessage
	if decoder.Decode(&stored) != nil || stored == nil || len(stored) > authority.MaxEvaluationPolicies {
		return nil, identityaccess.ErrUnavailable
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, identityaccess.ErrUnavailable
	}
	policies := make([]authority.AttachedPolicy, len(stored))
	for index := range stored {
		var item struct {
			Policy     iamv1.Policy           `json:"policy"`
			Version    storedPolicyVersion    `json:"version"`
			Attachment iamv1.PolicyAttachment `json:"attachment"`
			Membership *iamv1.GroupMembership `json:"membership,omitempty"`
		}
		if contractjson.DecodeObjectBytes(stored[index], maxStoredPolicyVersionBytes+4096, &item) != nil {
			return nil, identityaccess.ErrUnavailable
		}
		row := &policies[index]
		*row = authority.AttachedPolicy{Policy: item.Policy, Attachment: item.Attachment, Membership: item.Membership}
		version, profiles, err := value.resolvePolicyVersion(ctx, item.Version)
		if err != nil {
			return nil, err
		}
		row.Version, row.Profiles = version, profiles
		row.Policy.CreatedAt, row.Policy.UpdatedAt = row.Policy.CreatedAt.UTC(), row.Policy.UpdatedAt.UTC()
		row.Attachment.CreatedAt, row.Attachment.UpdatedAt = row.Attachment.CreatedAt.UTC(), row.Attachment.UpdatedAt.UTC()
		if row.Attachment.RevokedAt != nil {
			revoked := row.Attachment.RevokedAt.UTC()
			row.Attachment.RevokedAt = &revoked
		}
		if row.Membership != nil {
			row.Membership.CreatedAt, row.Membership.UpdatedAt = row.Membership.CreatedAt.UTC(), row.Membership.UpdatedAt.UTC()
			if row.Membership.RemovedAt != nil {
				removed := row.Membership.RemovedAt.UTC()
				row.Membership.RemovedAt = &removed
			}
			if iamv1.ValidateGroupMembership(*row.Membership) != nil {
				return nil, identityaccess.ErrUnavailable
			}
		}
		if iamv1.ValidatePolicy(row.Policy) != nil || iamv1.ValidatePolicyAttachment(row.Attachment) != nil || iamv1.ValidatePolicyVersion(row.Version) != nil {
			return nil, identityaccess.ErrUnavailable
		}
	}
	return policies, nil
}

// RecordAuthorizations writes decisions and audit events in the caller's
// serializable transaction. A failure in any group rolls back the whole call.
func (value *transaction) RecordAuthorizations(ctx context.Context, mutations ...identityaccess.AuthorizationMutation) error {
	if len(mutations) == 0 || len(mutations) > iamv1.MaxAuthorizationBatchItems {
		return identityaccess.ErrInvalidArgument
	}
	for len(mutations) > 0 {
		written, err := value.writeAuthorizationGroup(ctx, mutations)
		if err != nil {
			return err
		}
		mutations = mutations[written:]
	}
	return nil
}

func (value *transaction) writeAuthorizationGroup(ctx context.Context, mutations []identityaccess.AuthorizationMutation) (int, error) {
	const record = "SELECT iam.record_authorization($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, $6::jsonb, $7::integer, $8::jsonb, $9::jsonb)"
	const recordWindow = "SELECT iam.record_authorization_batch($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, $6::integer, $7::jsonb, $8::jsonb)"
	type decisionPair struct {
		Authorization json.RawMessage `json:"authorization"`
		Audit         json.RawMessage `json:"audit"`
	}
	var batch pgx.Batch
	first := mutations[0]
	shared := len(mutations) > 1 && first.Subject.Type == iamv1.SubjectUser && first.Subject.AccessKeyID == ""
	var pairs []decisionPair
	var policy, boundary []byte
	// Bound retained JSON for large policy evidence to one group plus
	// the final entry. A failure in any group rolls back the whole batch.
	const groupBytes = 1 << 20
	size := 0
	if err := value.CheckCurrentAuthorizationProfiles(ctx); err != nil {
		return 0, err
	}
	for _, mutation := range mutations {
		// The checker validates each reference and every request/decision
		// binding. It only reads the transaction's private declaration.
		profile, known := value.currentProfilesByProduct[mutation.Request.Profile.Product]
		if !known || iamv1.CheckAuthorizationDecisionForProfileAndRequest(mutation.Decision, mutation.Request, profile) != nil ||
			iamv1.ValidateSubject(mutation.Subject) != nil ||
			(mutation.Subject.Type == iamv1.SubjectRole) != (mutation.RoleEvidence != nil) ||
			(mutation.Subject.AccessKeyID != "") != (mutation.AccessKeyEvidence != nil) ||
			(mutation.AccessKeyEvidence != nil && mutation.AccessKeyEvidence.AccessKeyID != mutation.Subject.AccessKeyID) ||
			auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
			return 0, identityaccess.ErrInvalidArgument
		}
		if mutation.PolicyEvidence == nil || len(mutation.PolicyEvidence) > authority.MaxEvaluationPolicies {
			return 0, identityaccess.ErrUnavailable
		}
		// The private access-key evidence type rejects ordinary JSON.
		type keyEvidenceWire identityaccess.AccessKeyAuthorizationEvidence
		inputs := [...]any{
			struct {
				Request  iamv1.AuthorizationRequest  `json:"request"`
				Decision iamv1.AuthorizationDecision `json:"decision"`
			}{mutation.Request, mutation.Decision},
			mutation.AuditEvent, mutation.PolicyEvidence, mutation.BoundaryEvidence,
			mutation.RoleEvidence, (*keyEvidenceWire)(mutation.AccessKeyEvidence),
		}
		var encoded [len(inputs)][]byte
		for index, input := range inputs {
			data, err := json.Marshal(input)
			if err != nil {
				return 0, identityaccess.ErrUnavailable
			}
			defer clear(data)
			encoded[index] = data
			size += len(data)
		}
		// Equality includes attachment order, memberships, policy versions
		// and the complete boundary. Mixed evidence retains individual checks.
		if shared {
			if policy == nil {
				policy, boundary = encoded[2], encoded[3]
			}
			shared = mutation.AccountID == first.AccountID && mutation.Subject == first.Subject &&
				bytes.Equal(policy, encoded[2]) && bytes.Equal(boundary, encoded[3])
			pairs = append(pairs, decisionPair{Authorization: encoded[0], Audit: encoded[1]})
		}
		batch.Queue(record, string(mutation.AccountID), mutation.Subject.ID, encoded[0], encoded[1],
			encoded[2], encoded[3], authorizationDecisionContractVersion, encoded[4], encoded[5])
		if size >= groupBytes {
			break
		}
	}
	var err error
	switch {
	case batch.Len() == 1:
		_, err = value.tx.Exec(ctx, record, batch.QueuedQueries[0].Arguments...)
	case shared:
		items, encodeErr := json.Marshal(pairs)
		if encodeErr != nil {
			return 0, identityaccess.ErrUnavailable
		}
		defer clear(items)
		_, err = value.tx.Exec(ctx, recordWindow, string(first.AccountID), first.Subject.ID,
			items, policy, boundary, authorizationDecisionContractVersion, []byte("null"), []byte("null"))
	default:
		err = value.tx.SendBatch(ctx, &batch).Close()
	}
	return batch.Len(), mapSubjectDatabaseError("record IAM authorization", err)
}

func (value *transaction) ChangePassword(
	ctx context.Context,
	mutation identityaccess.PasswordMutation,
) (iamv1.ChangePasswordResponse, error) {
	if iamv1.ValidateID("organizationId", string(mutation.AccountID)) != nil ||
		iamv1.ValidateID("principalId", string(mutation.PrincipalID)) != nil ||
		iamv1.ValidateID("sessionId", string(mutation.SessionID)) != nil ||
		mutation.ExpectedPasswordHash == "" || mutation.NewPasswordHash == "" ||
		iamv1.ValidateDigest("historyDigest", mutation.ExpectedHistoryDigest) != nil ||
		mutation.ExpectedSettingsVersion == 0 || mutation.ExpectedSettingsVersion > 9007199254740991 ||
		iamv1.ValidateID("attemptId", mutation.AttemptID) != nil || mutation.AttemptSequence == 0 ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		return iamv1.ChangePasswordResponse{}, identityaccess.ErrInvalidArgument
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.ChangePasswordResponse{}, identityaccess.ErrUnavailable
	}
	var response iamv1.ChangePasswordResponse
	err = value.tx.QueryRow(
		ctx,
		"SELECT * FROM iam.change_password($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11)",
		string(mutation.AccountID),
		string(mutation.PrincipalID),
		string(mutation.ExpectedPasswordHash),
		string(mutation.NewPasswordHash),
		event,
		string(mutation.SessionID),
		mutation.RevokeOtherSessions,
		mutation.AttemptID,
		mutation.AttemptSequence,
		mutation.ExpectedHistoryDigest,
		mutation.ExpectedSettingsVersion,
	).Scan(&response.ChangedAt, &response.BootstrapFileRetirable)
	clear(event)
	if err != nil {
		return iamv1.ChangePasswordResponse{}, mapSubjectDatabaseError("change IAM password", err)
	}
	response.ChangedAt = response.ChangedAt.UTC()
	if iamv1.ValidateChangePasswordResponse(response) != nil ||
		response.ChangedAt != mutation.AuditEvent.OccurredAt {
		return iamv1.ChangePasswordResponse{}, identityaccess.ErrUnavailable
	}
	return response, nil
}

func (value *transaction) RevokeOtherSessions(ctx context.Context, mutation identityaccess.OtherSessionRevocationMutation) (iamv1.RevokeOtherSessionsResponse, error) {
	if iamv1.ValidateID("accountId", string(mutation.AccountID)) != nil || iamv1.ValidateID("userId", string(mutation.UserID)) != nil ||
		iamv1.ValidateID("actorSessionId", string(mutation.ActorSessionID)) != nil ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil ||
		mutation.AuditEvent.Action != auditv1.ActionIAMOtherSessionsRevoked || mutation.AuditEvent.TenantID != auditv1.TenantID(mutation.AccountID) ||
		mutation.AuditEvent.Actor.ID != auditv1.ActorID(mutation.UserID) {
		return iamv1.RevokeOtherSessionsResponse{}, identityaccess.ErrInvalidArgument
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.RevokeOtherSessionsResponse{}, identityaccess.ErrUnavailable
	}
	defer clear(event)
	result := iamv1.RevokeOtherSessionsResponse{APIVersion: iamv1.APIVersion, Kind: "OtherSessionsRevocation",
		AccountID: mutation.AccountID, UserID: mutation.UserID, CurrentSessionID: mutation.ActorSessionID, RequestID: mutation.AuditEvent.RequestID}
	var applied bool
	if err := value.tx.QueryRow(ctx, "SELECT * FROM iam.revoke_other_sessions($1,$2,$3,$4::jsonb)",
		mutation.AccountID, mutation.UserID, mutation.ActorSessionID, event).Scan(&result.RevokedCount, &result.CompletedAt, &applied); err != nil {
		return iamv1.RevokeOtherSessionsResponse{}, mapAuthorizationDatabaseError("revoke other IAM sessions", err)
	}
	result.CompletedAt = result.CompletedAt.UTC()
	result.Outcome = "EQUAL_REPLAY"
	if applied {
		result.Outcome = "APPLIED"
	}
	if iamv1.ValidateRevokeOtherSessionsResponse(result) != nil {
		return iamv1.RevokeOtherSessionsResponse{}, identityaccess.ErrUnavailable
	}
	return result, nil
}

func (value *transaction) RevokeSession(
	ctx context.Context,
	mutation identityaccess.SessionRevocationMutation,
) (iamv1.Revocation, bool, error) {
	if iamv1.ValidateID("organizationId", string(mutation.AccountID)) != nil ||
		iamv1.ValidateID("sessionId", string(mutation.SessionID)) != nil ||
		iamv1.ValidateID("actorPrincipalId", string(mutation.ActorPrincipalID)) != nil ||
		iamv1.ValidateID("actorSessionId", string(mutation.ActorSessionID)) != nil ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		return iamv1.Revocation{}, false, identityaccess.ErrInvalidArgument
	}
	var decisionID any
	if mutation.DecisionID != "" {
		if iamv1.ValidateID("decisionId", string(mutation.DecisionID)) != nil {
			return iamv1.Revocation{}, false, identityaccess.ErrInvalidArgument
		}
		decisionID = string(mutation.DecisionID)
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.Revocation{}, false, identityaccess.ErrUnavailable
	}
	var version uint64
	var revokedAt time.Time
	var applied bool
	err = value.tx.QueryRow(
		ctx,
		"SELECT * FROM iam.revoke_session($1, $2, $3, $4, $5::jsonb, $6)",
		string(mutation.AccountID),
		string(mutation.SessionID),
		string(mutation.ActorPrincipalID),
		decisionID,
		event,
		string(mutation.ActorSessionID),
	).Scan(&version, &revokedAt, &applied)
	clear(event)
	if err != nil {
		return iamv1.Revocation{}, false, mapAuthorizationDatabaseError("revoke IAM session", err)
	}
	result := iamv1.Revocation{
		APIVersion:      iamv1.APIVersion,
		Kind:            "Revocation",
		ID:              string(mutation.SessionID),
		ResourceVersion: version,
		RevokedAt:       revokedAt.UTC(),
	}
	if iamv1.ValidateRevocation(result) != nil {
		return iamv1.Revocation{}, false, identityaccess.ErrUnavailable
	}
	return result, applied, nil
}

func (value *transaction) ReadUserCreationPasswordSettings(ctx context.Context, read identityaccess.AccountRead) (iamv1.AccountPasswordSettings, uint64, error) {
	var encoded []byte
	var version uint64
	err := value.tx.QueryRow(ctx, "SELECT * FROM iam.read_user_creation_password_settings($1,$2,$3)",
		read.AccountID, read.ActorPrincipalID, read.DecisionID).Scan(&encoded, &version)
	if err != nil {
		return iamv1.AccountPasswordSettings{}, 0, mapAuthorizationDatabaseError("read user creation password settings", err)
	}
	var settings iamv1.AccountPasswordSettings
	if version == 0 || version > 9007199254740991 || json.Unmarshal(encoded, &settings) != nil {
		return iamv1.AccountPasswordSettings{}, 0, identityaccess.ErrUnavailable
	}
	return settings, version, nil
}

func (value *transaction) ReadPasswordTargetSettings(ctx context.Context, read identityaccess.AccountRead, action iamv1.Action, id string) (iamv1.AccountPasswordSettings, error) {
	var encoded []byte
	err := value.tx.QueryRow(ctx, "SELECT iam.read_password_target_settings($1,$2,$3,$4,$5,$6)",
		read.AccountID, read.ActorPrincipalID, read.ActorSessionID, read.DecisionID, action, id).Scan(&encoded)
	if err != nil {
		return iamv1.AccountPasswordSettings{}, mapAuthorizationDatabaseError("read password target settings", err)
	}
	var settings iamv1.AccountPasswordSettings
	if json.Unmarshal(encoded, &settings) != nil || iamv1.ValidateAccountPasswordSettings(settings) != nil {
		return iamv1.AccountPasswordSettings{}, identityaccess.ErrUnavailable
	}
	return settings, nil
}

func (value *transaction) CreateUser(
	ctx context.Context,
	mutation identityaccess.UserMutation,
) (iamv1.User, error) {
	boundaryValid := mutation.BoundaryPolicyID == "" && mutation.BoundaryID == "" && mutation.BoundaryPolicyResourceVersion == 0
	if mutation.BoundaryPolicyID != "" {
		boundaryValid = iamv1.ValidateID("boundaryId", mutation.BoundaryID) == nil &&
			iamv1.ValidateID("boundaryPolicyId", string(mutation.BoundaryPolicyID)) == nil &&
			mutation.BoundaryPolicyResourceVersion > 0 && mutation.BoundaryPolicyResourceVersion <= 9007199254740991
	}
	if iamv1.ValidateUser(mutation.User) != nil ||
		iamv1.ValidateID("actorPrincipalId", string(mutation.ActorPrincipalID)) != nil ||
		iamv1.ValidateID("actorSessionId", string(mutation.ActorSessionID)) != nil ||
		iamv1.ValidateID("decisionId", string(mutation.DecisionID)) != nil ||
		!boundaryValid ||
		mutation.PasswordHash == "" || mutation.ExpectedSettingsVersion == 0 || mutation.ExpectedSettingsVersion > 9007199254740991 ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		return iamv1.User{}, identityaccess.ErrInvalidArgument
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.User{}, identityaccess.ErrUnavailable
	}
	var createdAt, updatedAt time.Time
	err = value.tx.QueryRow(
		ctx,
		"SELECT * FROM iam.create_user($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)",
		string(mutation.User.AccountID),
		string(mutation.User.ID),
		mutation.User.LoginName,
		mutation.User.DisplayName,
		string(mutation.PasswordHash),
		string(mutation.ActorPrincipalID),
		string(mutation.ActorSessionID),
		string(mutation.DecisionID),
		mutation.BoundaryID,
		string(mutation.BoundaryPolicyID),
		mutation.BoundaryPolicyResourceVersion,
		event,
		mutation.ExpectedSettingsVersion,
	).Scan(&createdAt, &updatedAt)
	clear(event)
	if err != nil {
		return iamv1.User{}, mapAuthorizationDatabaseError("create IAM user", err)
	}
	stored := mutation.User
	stored.CreatedAt = createdAt.UTC()
	stored.UpdatedAt = updatedAt.UTC()
	if iamv1.ValidateUser(stored) != nil || stored.CreatedAt != mutation.User.CreatedAt ||
		stored.UpdatedAt != mutation.User.UpdatedAt {
		return iamv1.User{}, identityaccess.ErrUnavailable
	}
	return stored, nil
}

func (value *transaction) LookupPolicy(ctx context.Context, account iamv1.AccountID, id iamv1.PolicyID) (iamv1.Policy, bool, error) {
	if iamv1.ValidateID("accountId", string(account)) != nil || iamv1.ValidateID("policyId", string(id)) != nil {
		return iamv1.Policy{}, false, identityaccess.ErrInvalidArgument
	}
	var encoded []byte
	if err := value.tx.QueryRow(ctx, "SELECT iam.lookup_policy($1,$2)", string(account), string(id)).Scan(&encoded); err != nil {
		return iamv1.Policy{}, false, mapDatabaseError("read IAM policy", err)
	}
	if len(encoded) == 0 {
		return iamv1.Policy{}, false, nil
	}
	var policy iamv1.Policy
	if iamv1.DecodeRequest(bytes.NewReader(encoded), &policy) != nil {
		return iamv1.Policy{}, false, identityaccess.ErrUnavailable
	}
	policy.CreatedAt, policy.UpdatedAt = policy.CreatedAt.UTC(), policy.UpdatedAt.UTC()
	if iamv1.ValidatePolicy(policy) != nil {
		return iamv1.Policy{}, false, identityaccess.ErrUnavailable
	}
	return policy, true, nil
}

func decodePolicyAttachment(encoded []byte) (iamv1.PolicyAttachment, error) {
	var attachment iamv1.PolicyAttachment
	if iamv1.DecodeRequest(bytes.NewReader(encoded), &attachment) != nil {
		return attachment, identityaccess.ErrUnavailable
	}
	attachment.CreatedAt, attachment.UpdatedAt = attachment.CreatedAt.UTC(), attachment.UpdatedAt.UTC()
	if attachment.RevokedAt != nil {
		utc := attachment.RevokedAt.UTC()
		attachment.RevokedAt = &utc
	}
	if iamv1.ValidatePolicyAttachment(attachment) != nil {
		return iamv1.PolicyAttachment{}, identityaccess.ErrUnavailable
	}
	return attachment, nil
}

func (value *transaction) LookupPolicyAttachment(ctx context.Context, account iamv1.AccountID, id iamv1.PolicyAttachmentID) (iamv1.PolicyAttachment, bool, error) {
	if iamv1.ValidateID("accountId", string(account)) != nil || iamv1.ValidateID("attachmentId", string(id)) != nil {
		return iamv1.PolicyAttachment{}, false, identityaccess.ErrInvalidArgument
	}
	var encoded []byte
	if err := value.tx.QueryRow(ctx, "SELECT iam.lookup_policy_attachment($1,$2)", string(account), string(id)).Scan(&encoded); err != nil {
		return iamv1.PolicyAttachment{}, false, mapDatabaseError("read IAM policy attachment", err)
	}
	if len(encoded) == 0 {
		return iamv1.PolicyAttachment{}, false, nil
	}
	attachment, err := decodePolicyAttachment(encoded)
	return attachment, err == nil, err
}

func validPolicyAttachmentChangeLookup(value identityaccess.PolicyAttachmentChangeLookup) bool {
	return iamv1.ValidateID("accountId", string(value.AccountID)) == nil &&
		iamv1.ValidateID("actorPrincipalId", string(value.ActorPrincipalID)) == nil &&
		iamv1.ValidateID("actorSessionId", string(value.ActorSessionID)) == nil &&
		iamv1.ValidateID("requestId", value.RequestID) == nil
}

func validPolicyAttachmentChangeReference(value identityaccess.PolicyAttachmentChangeReference) bool {
	if iamv1.ValidateID("accountId", string(value.AccountID)) != nil ||
		iamv1.ValidateID("actorPrincipalId", string(value.ActorPrincipalID)) != nil ||
		iamv1.ValidateID("requestId", value.RequestID) != nil ||
		iamv1.ValidateID("attachmentId", string(value.AttachmentID)) != nil {
		return false
	}
	switch value.Scope {
	case iamv1.AuthorityScopeTenant:
		return value.InstallationID == ""
	case iamv1.AuthorityScopeInstallation:
		return iamv1.ValidateID("installationId", value.InstallationID) == nil
	default:
		return false
	}
}

func (value *transaction) LookupPolicyAttachmentChangeReference(
	ctx context.Context,
	lookup identityaccess.PolicyAttachmentChangeLookup,
) (identityaccess.PolicyAttachmentChangeReference, bool, error) {
	if !validPolicyAttachmentChangeLookup(lookup) {
		return identityaccess.PolicyAttachmentChangeReference{}, false, identityaccess.ErrInvalidArgument
	}
	var encoded []byte
	if err := value.tx.QueryRow(ctx, "SELECT iam.lookup_policy_attachment_change_reference($1,$2,$3,$4)",
		string(lookup.AccountID), string(lookup.ActorPrincipalID), string(lookup.ActorSessionID), lookup.RequestID).Scan(&encoded); err != nil {
		return identityaccess.PolicyAttachmentChangeReference{}, false, mapDatabaseError("locate IAM policy attachment change", err)
	}
	if len(encoded) == 0 {
		return identityaccess.PolicyAttachmentChangeReference{}, false, nil
	}
	var reference identityaccess.PolicyAttachmentChangeReference
	if iamv1.DecodeRequest(bytes.NewReader(encoded), &reference) != nil || !validPolicyAttachmentChangeReference(reference) ||
		reference.AccountID != lookup.AccountID || reference.ActorPrincipalID != lookup.ActorPrincipalID || reference.RequestID != lookup.RequestID {
		return identityaccess.PolicyAttachmentChangeReference{}, false, identityaccess.ErrUnavailable
	}
	return reference, true, nil
}

func (value *transaction) ReadPolicyAttachmentChange(
	ctx context.Context,
	read identityaccess.PolicyAttachmentChangeRead,
) (iamv1.PolicyAttachmentChange, error) {
	if !validPolicyAttachmentChangeLookup(read.PolicyAttachmentChangeLookup) ||
		!validPolicyAttachmentChangeReference(read.Reference) || read.Reference.AccountID != read.AccountID ||
		read.Reference.ActorPrincipalID != read.ActorPrincipalID || read.Reference.RequestID != read.RequestID ||
		iamv1.ValidateID("decisionId", string(read.DecisionID)) != nil {
		return iamv1.PolicyAttachmentChange{}, identityaccess.ErrInvalidArgument
	}
	var installationID any
	if read.Reference.InstallationID != "" {
		installationID = read.Reference.InstallationID
	}
	var encoded []byte
	if err := value.tx.QueryRow(ctx, "SELECT iam.read_policy_attachment_change($1,$2,$3,$4,$5,$6,$7,$8)",
		string(read.AccountID), string(read.ActorPrincipalID), string(read.ActorSessionID), read.RequestID,
		string(read.Reference.AttachmentID), string(read.Reference.Scope), installationID, string(read.DecisionID)).Scan(&encoded); err != nil {
		return iamv1.PolicyAttachmentChange{}, mapAuthorizationDatabaseError("read IAM policy attachment change", err)
	}
	change, err := iamv1.DecodePolicyAttachmentChange(bytes.NewReader(encoded))
	if err != nil || change.AccountID != read.AccountID || change.ActorPrincipalID != read.ActorPrincipalID || change.RequestID != read.RequestID {
		return iamv1.PolicyAttachmentChange{}, identityaccess.ErrUnavailable
	}
	return change, nil
}

func (value *transaction) CreatePolicyAttachment(ctx context.Context, mutation identityaccess.PolicyAttachmentMutation) (iamv1.PolicyAttachment, error) {
	attachment := mutation.Attachment
	if iamv1.ValidateID("actorSessionId", string(mutation.ActorSessionID)) != nil ||
		iamv1.ValidatePolicyAttachment(attachment) != nil || iamv1.ValidateCreatePolicyAttachmentRequest(iamv1.CreatePolicyAttachmentRequest{
		Target: attachment.Target, PolicyID: attachment.PolicyID, PolicyResourceVersion: mutation.PolicyResourceVersion, RequestID: mutation.AuditEvent.RequestID}) != nil ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		return iamv1.PolicyAttachment{}, identityaccess.ErrInvalidArgument
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.PolicyAttachment{}, identityaccess.ErrUnavailable
	}
	var encoded []byte
	err = value.tx.QueryRow(ctx, "SELECT iam.create_policy_attachment($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)",
		string(attachment.AccountID), string(attachment.ID), string(attachment.Target.Kind), attachment.Target.ID, string(attachment.PolicyID), mutation.PolicyResourceVersion,
		string(mutation.ActorPrincipalID), string(mutation.DecisionID), event, string(mutation.ActorSessionID)).Scan(&encoded)
	if err != nil {
		return iamv1.PolicyAttachment{}, mapAuthorizationDatabaseError("create IAM policy attachment", err)
	}
	return decodePolicyAttachment(encoded)
}

func (value *transaction) RevokePolicyAttachment(ctx context.Context, mutation identityaccess.PolicyAttachmentRevocationMutation) (iamv1.Revocation, bool, error) {
	if iamv1.ValidateID("actorSessionId", string(mutation.ActorSessionID)) != nil ||
		iamv1.ValidateID("accountId", string(mutation.AccountID)) != nil || iamv1.ValidateID("attachmentId", string(mutation.AttachmentID)) != nil ||
		iamv1.ValidateRevokePolicyAttachmentRequest(iamv1.RevokePolicyAttachmentRequest{ResourceVersion: mutation.ResourceVersion, RequestID: mutation.AuditEvent.RequestID}) != nil ||
		auditv1.ValidateEventForSource(auditv1.SourceIAM, mutation.AuditEvent) != nil {
		return iamv1.Revocation{}, false, identityaccess.ErrInvalidArgument
	}
	event, err := json.Marshal(mutation.AuditEvent)
	if err != nil {
		return iamv1.Revocation{}, false, identityaccess.ErrUnavailable
	}
	result := iamv1.Revocation{APIVersion: iamv1.APIVersion, Kind: "Revocation", ID: string(mutation.AttachmentID)}
	var applied bool
	err = value.tx.QueryRow(ctx, "SELECT * FROM iam.revoke_policy_attachment($1,$2,$3,$4,$5,$6::jsonb,$7)",
		string(mutation.AccountID), string(mutation.AttachmentID), mutation.ResourceVersion, string(mutation.ActorPrincipalID),
		string(mutation.DecisionID), event, string(mutation.ActorSessionID)).Scan(&result.ResourceVersion, &result.RevokedAt, &applied)
	if err != nil {
		return iamv1.Revocation{}, false, mapAuthorizationDatabaseError("revoke IAM policy attachment", err)
	}
	result.RevokedAt = result.RevokedAt.UTC()
	if iamv1.ValidateRevocation(result) != nil {
		return iamv1.Revocation{}, false, identityaccess.ErrUnavailable
	}
	return result, applied, nil
}

func (value *transaction) Readiness(
	ctx context.Context,
) (identityaccess.ReadinessSnapshot, error) {
	if err := value.CheckCurrentAuthorizationProfiles(ctx); err != nil {
		return identityaccess.ReadinessSnapshot{}, err
	}
	var snapshot identityaccess.ReadinessSnapshot
	if err := value.tx.QueryRow(ctx, "SELECT * FROM iam.readiness()").Scan(
		&snapshot.Ready,
		&snapshot.SchemaVersion,
		&snapshot.CheckedAt,
	); err != nil {
		return identityaccess.ReadinessSnapshot{}, mapDatabaseError("read IAM readiness", err)
	}
	snapshot.CheckedAt = snapshot.CheckedAt.UTC()
	if snapshot.SchemaVersion == 0 || snapshot.CheckedAt.IsZero() {
		return identityaccess.ReadinessSnapshot{}, identityaccess.ErrUnavailable
	}
	return snapshot, nil
}
