package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

func (t *transaction) IsEnterpriseAdministrator(ctx context.Context, tenant iamv1.AccountID, user iamv1.PrincipalID) (bool, error) {
	var designated bool
	err := t.tx.QueryRow(ctx, "SELECT iam.is_enterprise_administrator($1,$2)", tenant, user).Scan(&designated)
	if err != nil {
		return false, mapAuthorizationDatabaseError("read enterprise designation", err)
	}
	return designated, nil
}

func (t *transaction) ReadEnterprise(ctx context.Context, actor identityaccess.AccountRead, q identityaccess.EnterpriseQuery) (identityaccess.EnterpriseView, error) {
	var view identityaccess.EnterpriseView
	var raw []byte
	err := t.tx.QueryRow(ctx, "SELECT iam.read_enterprise($1,$2,$3,$4,$5,$6,$7)", actor.AccountID, actor.ActorPrincipalID, actor.DecisionID,
		q.Selection, q.ID, q.RequestID, q.Digest).Scan(&raw)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "ME404" {
			return view, identityaccess.ErrEnterpriseNotFound
		}
		return view, mapAuthorizationDatabaseError("read enterprise", err)
	}
	if json.Unmarshal(raw, &view) != nil {
		return view, identityaccess.ErrUnavailable
	}
	dir := &view.Directory
	dir.Enterprise.CreatedAt = dir.Enterprise.CreatedAt.UTC()
	dir.Enterprise.UpdatedAt = dir.Enterprise.UpdatedAt.UTC()
	for i := range view.Items {
		view.Items[i].CreatedAt = view.Items[i].CreatedAt.UTC()
		view.Items[i].UpdatedAt = view.Items[i].UpdatedAt.UTC()
	}
	for i := range dir.Accounts {
		normalizeAccount(&dir.Accounts[i])
		if iamv1.ValidateAccount(dir.Accounts[i]) != nil {
			return view, identityaccess.ErrUnavailable
		}
	}
	switch q.Selection {
	case identityaccess.EnterpriseList:
		if view.Items == nil {
			return view, identityaccess.ErrUnavailable
		}
	case identityaccess.AccountEnterprise:
	default:
		if dir.Enterprise.ID == "" && q.Opening() && !view.Completed {
			return view, nil
		}
		if dir.Enterprise.ID == "" || len(dir.Accounts) != dir.Enterprise.AccountCount || dir.Enterprise.AccountCount < 1 || dir.Enterprise.AccountCount > dir.Enterprise.AccountLimit {
			return view, identityaccess.ErrUnavailable
		}
		if q.Local() && (dir.AccountID != actor.AccountID || dir.Enterprise.HomeAccountID != actor.AccountID || dir.Enterprise.AdministratorID != actor.ActorPrincipalID || dir.Members == nil || dir.Departments == nil) {
			return view, identityaccess.ErrUnavailable
		}
		if !q.Local() && (dir.Enterprise.ID != q.ID || dir.AccountID != "" || dir.Members != nil || dir.Departments != nil) {
			return view, identityaccess.ErrUnavailable
		}
	}
	return view, nil
}

func (t *transaction) ApplyEnterpriseChange(ctx context.Context, m identityaccess.EnterpriseMutation) error {
	event, err := json.Marshal(m.AuditEvent)
	if err != nil {
		return identityaccess.ErrUnavailable
	}
	defer clear(event)
	_, err = t.tx.Exec(ctx, `SELECT iam.apply_enterprise_change($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb)`,
		m.Actor.AccountID, m.Actor.ActorPrincipalID, m.Actor.DecisionID, m.Operation, m.ID, m.DisplayName, m.AccountID, m.AccountLimit, m.ParentID, m.ResourceVersion,
		m.Administrator.ID, m.Administrator.LoginName, m.Administrator.DisplayName, string(m.Administrator.PasswordHash), event)
	return mapAuthorizationDatabaseError("apply enterprise change", err)
}
