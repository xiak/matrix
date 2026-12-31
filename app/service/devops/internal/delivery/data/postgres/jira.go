package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func (r *ControlPlaneRepository) JiraGrant(ctx context.Context, p port.JiraPrincipal, binding string) (uint64, []byte, error) {
	var version uint64
	var sealed []byte
	err := r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT version,sealed FROM delivery.jira_grants
  WHERE tenant_id=$1 AND (project_id=$2 OR member_id<>'') AND member_id=$3 AND connection_digest=$4`, p.Tenant, p.Project, p.Member, binding).Scan(&version, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return 0, nil, domain.ErrJiraUnavailable
	}
	return version, sealed, nil
}

// No previous ciphertext in the audit stream, including after disconnect.
func (r *ControlPlaneRepository) ReplaceJiraGrant(ctx context.Context, p port.JiraPrincipal, binding string, expected uint64, sealed []byte, op, actor, decision string) error {
	err := r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var err error
		if expected == 0 {
			_, err = tx.Exec(ctx, `INSERT INTO delivery.jira_grants (tenant_id,project_id,member_id,connection_digest,version,sealed)
   VALUES ($1,$2,$3,$4,1,$5)`, p.Tenant, p.Project, p.Member, binding, sealed)
		} else {
			tag, e := tx.Exec(ctx, `UPDATE delivery.jira_grants SET version=version+1,sealed=$6
     WHERE tenant_id=$1 AND (project_id=$2 OR member_id<>'') AND member_id=$3 AND connection_digest=$4 AND version=$5`, p.Tenant, p.Project, p.Member, binding, expected, sealed)
			if e != nil {
				return e
			}
			if tag.RowsAffected() != 1 {
				return domain.ErrJiraChanged
			}
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO delivery.jira_grant_log (tenant_id,project_id,member_id,connection_digest,version,action,actor,decision)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, p.Tenant, p.Project, p.Member, binding, expected+1, op, actor, decision)
		return err
	})
	var pe *pgconn.PgError
	if errors.Is(err, domain.ErrJiraChanged) || errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "40001") {
		return domain.ErrJiraChanged
	}
	if err != nil {
		return domain.ErrJiraUnavailable
	}
	return nil
}
