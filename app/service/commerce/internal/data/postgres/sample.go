package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
)

// Sample is installed on the resource owner's side. The reporter needs
// CONNECT, no membership in other roles and no access to application rows.
// Re-send the original observation on retry. A new reading is a new fact.
type Sample struct {
	DSN      string `json:"dsn"`
	Account  string `json:"account"`
	Resource string `json:"resource"`
	Meter    string `json:"meter"`
	ID       string `json:"id"`
}

func (s Sample) Read(ctx context.Context) (cost.Fact, error) {
	if s.DSN == "" || s.Account == "" || s.Resource == "" || s.Meter == "" || s.ID == "" {
		return cost.Fact{}, cost.Invalid
	}
	db, err := pgx.Connect(ctx, s.DSN)
	if err != nil {
		return cost.Fact{}, err
	}
	defer db.Close(ctx)
	var safe bool
	err = db.QueryRow(ctx, `SELECT current_user='commerce_meter' AND session_user=current_user
 AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid)
 AND NOT EXISTS(SELECT FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
 WHERE t.relkind IN ('r','p','v','m','f') AND n.nspname NOT IN ('pg_catalog','information_schema')
 AND (has_any_column_privilege(current_user,t.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,t.oid,'DELETE,TRUNCATE,TRIGGER')))
 FROM pg_roles r WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		return cost.Fact{}, cost.Invalid
	}
	f := cost.Fact{ID: s.ID, Source: "managed-pg", Account: s.Account, Resource: s.Resource, Meter: s.Meter, Unit: "database-byte-sample"}
	err = db.QueryRow(ctx, `WITH sample AS MATERIALIZED (SELECT pg_database_size(current_database()) AS bytes)
 SELECT statement_timestamp(),bytes,clock_timestamp() FROM sample`).Scan(&f.From, &f.Quantity, &f.Until)
	if err != nil || !f.Until.After(f.From) || f.Quantity <= 0 {
		return cost.Fact{}, cost.Invalid
	}
	f.From, f.Until = f.From.UTC(), f.Until.UTC()
	return f, nil
}
