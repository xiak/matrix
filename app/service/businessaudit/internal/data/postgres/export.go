package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

func (l Ledger) Request(ctx context.Context, r usecase.ExportRequest) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		p, err := (transaction{l.Authority, ctx, tx}).lockSubscription(r.Space)
		if err != nil {
			return err
		}
		if !p.AllowsExport(r.RequestedBy, r.Count) {
			return domain.Denied
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO exports(id,request,expires) VALUES ($1,$2,$3)", r.ID, b, r.Expires)
		return err
	})
}

func (l Ledger) Inspect(ctx context.Context, id string) (usecase.ExportOrder, error) {
	var order usecase.ExportOrder
	err := l.within(ctx, func(tx pgx.Tx) error {
		if _, err := (transaction{l.Authority, ctx, tx}).LockSpace(l.Space); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, "SELECT request,approver FROM exports WHERE id=$1 AND consumed_at IS NULL", id).Scan(&order.Request, &order.ApprovedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Denied
		}
		return err
	})
	if err != nil {
		return usecase.ExportOrder{}, err
	}
	return order, nil
}

func (l Ledger) Approve(ctx context.Context, r usecase.ExportRequest, who domain.Principal, now time.Time) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		p, err := (transaction{l.Authority, ctx, tx}).lockSubscription(r.Space)
		if err != nil {
			return err
		}
		if !p.AllowsExport(r.RequestedBy, r.Count) {
			return domain.Denied
		}
		result, err := tx.Exec(ctx, `UPDATE exports SET approver=$3,approved_at=$4 WHERE id=$1 AND request=$2 AND approver IS NULL
    AND expires>$4 AND consumed_at IS NULL`, r.ID, r, who, now)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return domain.Denied
		}
		return nil
	})
}

func (l Ledger) Consume(ctx context.Context, m usecase.Manifest) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		r := m.Order.Request
		p, err := (transaction{l.Authority, ctx, tx}).lockSubscription(r.Space)
		if err != nil {
			return err
		}
		if !p.AllowsExport(r.RequestedBy, r.Count) {
			return domain.Denied
		}
		result, err := tx.Exec(ctx, `UPDATE exports SET consumed_at=$4,content_digest=$5 WHERE id=$1 AND request=$2 AND approver=$3
    AND expires>$4 AND consumed_at IS NULL`, r.ID, r, m.Order.ApprovedBy, m.Generated, m.Content)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return domain.Denied
		}
		return nil
	})
}
