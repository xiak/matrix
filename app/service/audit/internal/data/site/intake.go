package site

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

type Intake struct{ Pool *pgxpool.Pool }

// The first transaction on a connection never inherits another peer's
// scope. RLS joins the active epoch to the verified TLS leaf fingerprint.
// Authorization and receipt advancement share the source row lock.
func (i Intake) Commit(ctx context.Context, peer string, r d.Transfer) (d.Receipt, error) {
	var ack d.Receipt
	err := pgx.BeginFunc(ctx, i.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('matrix.peer',$1,true),set_config('statement_timeout','3s',true),set_config('lock_timeout','1s',true)`, peer); err != nil {
			return err
		}
		var scope, coverage string
		var epoch int64
		err := tx.QueryRow(ctx, `SELECT s.scope,s.epoch,s.revision,s.position,s.receipt,s.file_id,s.end_offset,s.coverage
   FROM site.sources s JOIN site.credentials c USING(scope,source,epoch)
   WHERE source=$1 AND state='ACTIVE' AND c.fingerprint=$2 AND
    pg_has_role(current_user,'matrix_site_intake','MEMBER') AND
    NOT has_table_privilege(current_user,'site.records','SELECT,UPDATE,DELETE,TRUNCATE') AND
    NOT EXISTS(SELECT FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls OR rolcreaterole))
   FOR UPDATE OF s`, r.Source, peer).Scan(&scope, &epoch, &ack.Revision, &ack.Head.Sequence, &ack.Head.Receipt, &ack.Head.File, &ack.Head.Offset, &coverage)
		if errors.Is(err, pgx.ErrNoRows) {
			return d.ErrForbidden
		}
		if err != nil {
			return err
		}
		if r.Revision == 0 {
			return nil
		}
		if r.Revision != ack.Revision || r.After != ack.Head {
			return d.ErrConflict
		}
		if coverage == "GAP" && len(r.Items) > 0 {
			return d.ErrGap
		}
		batch := &pgx.Batch{}
		for _, o := range r.Items {
			ack.Head, err = ack.Head.Append(r.Source, o)
			if err != nil {
				return err
			}
			batch.Queue(`INSERT INTO site.records(scope,source,epoch,seq,file_id,start_offset,end_offset,evidence,receipt)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, scope, r.Source, epoch, ack.Head.Sequence, o.File, o.Start, o.End, o, ack.Head.Receipt)
		}
		batch.Queue(`UPDATE site.sources SET position=$3,receipt=$4,file_id=$5,end_offset=$6,last_contact=clock_timestamp(),
    coverage=CASE WHEN coverage='GAP' THEN 'GAP' ELSE $7 END
    WHERE scope=$1 AND source=$2`, scope, r.Source, ack.Head.Sequence, ack.Head.Receipt, ack.Head.File, ack.Head.Offset, r.Coverage)
		return tx.SendBatch(ctx, batch).Close()
	})
	if err != nil {
		return d.Receipt{}, err
	}
	return ack, nil
}
