package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

func (v *transaction) FederationSettings(ctx context.Context, actor authority.SubjectContext, src identityaccess.FederationSource, cmd *iamv1.SetFederationRequest) (iamv1.FederationProvider, error) {
	var intent, raw []byte
	var out iamv1.FederationProvider
	if cmd != nil {
		b, err := json.Marshal(cmd)
		if err != nil {
			return out, identityaccess.ErrInvalidArgument
		}
		intent = b
	}
	err := v.tx.QueryRow(ctx, "SELECT iam.federation_settings($1,$2,$3,$4,$5,$6,$7::jsonb)", actor.Organization.ID, actor.Principal.ID, actor.Session.ID, src.ProviderID, src.Trust, src.Protocol, intent).Scan(&raw)
	if err != nil {
		return out, mapAuthorizationDatabaseError("manage federation", err)
	}
	if json.Unmarshal(raw, &out) != nil {
		return out, identityaccess.ErrUnavailable
	}
	return out, nil
}

func (v *transaction) FederationMatch(ctx context.Context, src identityaccess.FederationSource, subject string) (uint64, iamv1.PrincipalID, error) {
	var version uint64
	var user iamv1.PrincipalID
	err := v.tx.QueryRow(ctx, "SELECT * FROM iam.federation_match($1,$2,$3,$4)", src.AccountID, src.ProviderID, src.Trust, subject).Scan(&version, &user)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", identityaccess.ErrUnauthenticated
	}
	return version, user, mapAuthorizationDatabaseError("match federation", err)
}

func (v *transaction) FederationLogin(ctx context.Context, actor authority.SubjectContext) (identityaccess.FederationLogin, error) {
	var out identityaccess.FederationLogin
	var raw []byte
	err := v.tx.QueryRow(ctx, "SELECT iam.federation_session($1,$2,$3)", actor.Organization.ID, actor.Principal.ID, actor.Session.ID).Scan(&raw)
	if err != nil {
		return out, mapAuthorizationDatabaseError("read federation", err)
	}
	if json.Unmarshal(raw, &out) != nil || out.ProviderID == "" {
		return out, identityaccess.ErrUnauthenticated
	}
	out.AccountID = actor.Organization.ID
	return out, nil
}

func (v *transaction) IssueFederationSession(ctx context.Context, m identityaccess.SessionMutation, p identityaccess.FederationProof) (iamv1.Session, error) {
	s := m.Session
	evt, err := json.Marshal(m.AuditEvent)
	if err != nil || iamv1.ValidateSession(s) != nil {
		return iamv1.Session{}, identityaccess.ErrInvalidArgument
	}
	lifetime := s.ExpiresAt.Sub(s.IssuedAt) / time.Second
	err = v.tx.QueryRow(ctx, "SELECT * FROM iam.issue_federation_session($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12)", s.ID, s.AccountID, s.PrincipalID, m.LookupDigest, m.VerificationDigest, int(lifetime), evt, p.ProviderID, p.Trust, p.Version, p.Subject, p.SessionIndex).Scan(&s.IssuedAt, &s.ExpiresAt)
	if err != nil {
		return iamv1.Session{}, mapAuthorizationDatabaseError("issue federation session", err)
	}
	s.IssuedAt = s.IssuedAt.UTC()
	s.ExpiresAt = s.ExpiresAt.UTC()
	return s, nil
}
