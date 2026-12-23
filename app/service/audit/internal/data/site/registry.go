package site

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

type Registry struct{ Pool *pgxpool.Pool }

func (l Registry) WithinSource(ctx context.Context, p d.Principal, r auditv1.SiteRequest, apply func(d.Registration, d.Grant, int64) (d.Registration, error)) (auditv1.SiteStatus, error) {
	out := auditv1.SiteStatus{TenantID: auditv1.TenantID(p.Tenant), Name: r.Name, Recent: []auditv1.SiteObservation{}}
	scoped, _ := json.Marshal([2]string{p.Installation, p.Tenant})
	scope := string(scoped)
	err := pgx.BeginFunc(ctx, l.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('matrix.site_scope',$1,true),set_config('statement_timeout','4s',true),set_config('lock_timeout','1s',true)`, scope); err != nil {
			return err
		}
		var g d.Grant
		err := tx.QueryRow(ctx, `SELECT operate,approve FROM site.grants WHERE scope=$1 AND principal=$2
   AND pg_has_role(current_user,'matrix_exchange_runtime','MEMBER')
   AND NOT has_table_privilege(current_user,'site.records','INSERT,UPDATE,DELETE,TRUNCATE')
   AND NOT has_table_privilege(current_user,'site.grants','INSERT,UPDATE,DELETE,TRUNCATE')
   AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls OR rolcreaterole))`, scope, p.User).Scan(&g.Operate, &g.Approve)
		if errors.Is(err, pgx.ErrNoRows) {
			return d.ErrForbidden
		}
		if err != nil {
			return err
		}
		var s d.Registration
		var head d.Checkpoint
		q := `SELECT source,state,proposer,reviewer,revision,epoch,position,receipt,file_id,end_offset,last_contact,
   CASE WHEN coverage='GAP' THEN 'GAP' WHEN last_contact IS NULL THEN 'UNSEEN'
   WHEN last_contact<clock_timestamp()-interval '15 seconds' THEN 'STALE' ELSE coverage END
   FROM site.sources WHERE scope=$1 AND name=$2`
		if r.RequestID != "" {
			q += " FOR UPDATE"
		}
		err = tx.QueryRow(ctx, q, scope, r.Name).Scan(&out.Source, &s.State, &s.Owner, &s.Reviewer, &s.Revision, &s.Epoch, &head.Sequence, &head.Receipt, &head.File, &head.Offset, &out.LastContact, &out.Coverage)
		if errors.Is(err, pgx.ErrNoRows) {
			return d.ErrForbidden
		}
		if err != nil {
			return err
		}
		var available int64
		err = tx.QueryRow(ctx, `SELECT COALESCE(max(epoch),0) FROM site.credentials WHERE scope=$1 AND source=$2`, scope, out.Source).Scan(&available)
		if err != nil {
			return err
		}
		if r.RequestID != "" {
			var same bool
			err = tx.QueryRow(ctx, `SELECT source=$4 AND command=$5 AND revision=$6 FROM site.commands
    WHERE scope=$1 AND principal=$2 AND request_id=$3`, scope, p.User, r.RequestID, out.Source, r.Command, r.Revision).Scan(&same)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				s, err = apply(s, g, available)
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `UPDATE site.sources SET state=$3,proposer=$4,reviewer=$5,revision=$6,epoch=$7,last_contact=NULL
      WHERE scope=$1 AND source=$2`, scope, out.Source, s.State, s.Owner, s.Reviewer, s.Revision, s.Epoch)
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `INSERT INTO site.commands(scope,source,principal,decision,request_id,command,revision,epoch)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, scope, out.Source, p.User, p.Decision, r.RequestID, r.Command, r.Revision, s.Epoch)
				if err != nil {
					return err
				}
				out.LastContact = nil
				if out.Coverage != "GAP" {
					out.Coverage = "UNSEEN"
				}
			case err != nil:
				return err
			case !same:
				return d.ErrConflict
			}
		}
		out.State, out.Revision, out.Epoch = s.State, s.Revision, s.Epoch
		out.Position, out.Receipt = head.Sequence, head.Receipt
		out.CanRequest = g.Operate && (s.State == "REGISTERED" || s.State == "REVOKED") && available > s.Epoch
		out.CanApprove = g.Approve && s.State == "REQUESTED" && s.Owner != p.User && s.Epoch == available
		out.CanRevoke = g.Operate && (s.State == "REQUESTED" || s.State == "ACTIVE")
		pin := s.Epoch
		if out.CanRequest {
			pin = available
		}
		if pin > 0 {
			if err := tx.QueryRow(ctx, `SELECT fingerprint FROM site.credentials WHERE scope=$1 AND source=$2 AND epoch=$3`, scope, out.Source, pin).Scan(&out.CertificateFingerprint); err != nil {
				return err
			}
		}
		if r.Command == "verify" {
			if err = verify(ctx, tx, scope, out.Source, head); err != nil {
				return err
			}
			out.Verified = true
		}
		rows, err := tx.Query(ctx, `SELECT seq,evidence,received_at FROM site.records WHERE scope=$1 AND source=$2 AND seq<=$3 ORDER BY seq DESC LIMIT 12`, scope, out.Source, head.Sequence)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o d.Observation
			var item auditv1.SiteObservation
			if err = rows.Scan(&item.Sequence, &o, &item.ReceivedAt); err != nil {
				return err
			}
			item.OccurredAt, item.Method, item.Status, item.RequestID = o.At, o.Method, o.Status, o.RequestID
			out.Recent = append(out.Recent, item)
		}
		return rows.Err()
	})
	if err != nil {
		return auditv1.SiteStatus{}, err
	}
	return out, nil
}

func verify(ctx context.Context, tx pgx.Tx, scope, source string, head d.Checkpoint) error {
	rows, err := tx.Query(ctx, `SELECT seq,file_id,start_offset,end_offset,evidence,receipt FROM site.records
  WHERE scope=$1 AND source=$2 AND seq<=$3 ORDER BY seq`, scope, source, head.Sequence)
	if err != nil {
		return err
	}
	defer rows.Close()
	var seen d.Checkpoint
	for rows.Next() {
		var seq, start, end int64
		var file, receipt string
		var o d.Observation
		if err = rows.Scan(&seq, &file, &start, &end, &o, &receipt); err != nil {
			return err
		}
		seen, err = seen.Append(source, o)
		if err != nil || file != o.File || start != o.Start || end != o.End || seq != seen.Sequence || receipt != seen.Receipt {
			return d.ErrGap
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if seen != head {
		return d.ErrGap
	}
	return nil
}
