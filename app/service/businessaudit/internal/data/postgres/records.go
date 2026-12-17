package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Records takes a consistent snapshot. The pilot fails closed above the
// inspection budget instead of signing a truncated query result.
func (l Ledger) Records(ctx context.Context, source string) ([]domain.Record, error) {
	var result []domain.Record
	err := l.within(ctx, func(tx pgx.Tx) error {
		if _, err := (transaction{l.Authority, ctx, tx}).LockSpace(l.Space); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT seq,event_id,received_at,payload,receipt,digest FROM evidence
   WHERE space=$1 AND source=$2 ORDER BY seq LIMIT 4097`, l.Space, source)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seq int64
			var id, digest string
			var received time.Time
			var r domain.Record
			if err := rows.Scan(&seq, &id, &received, &r.Event, &r.Receipt, &digest); err != nil {
				return err
			}
			if len(result) >= 4096 {
				return domain.Exhausted
			}
			if seq != r.Receipt.Sequence || id != r.Receipt.EventID || !received.Equal(r.Receipt.Received) || digest != r.Receipt.Digest {
				return domain.Corrupt
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
