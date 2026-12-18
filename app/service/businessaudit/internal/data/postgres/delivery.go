package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Select and confirm use separate short transactions. A slow or disconnected
// index must not hold the workspace admission lock.
func (l Ledger) Next(ctx context.Context, source string) (domain.Record, bool, error) {
	var record domain.Record
	var found bool
	err := l.within(ctx, func(tx pgx.Tx) error {
		if _, err := (transaction{l.Authority, ctx, tx}).LockSpace(l.Space); err != nil {
			return err
		}
		if err := l.local(ctx, tx); err != nil {
			return err
		}
		var err error
		record, found, err = l.next(ctx, tx, source)
		return err
	})
	if err != nil {
		return domain.Record{}, false, err
	}
	return record, found, nil
}

func (l Ledger) next(ctx context.Context, tx pgx.Tx, source string) (domain.Record, bool, error) {
	var data domain.Record
	var seq int64
	var previous, digest string
	err := tx.QueryRow(ctx, `SELECT d.seq,e.receipt,e.payload,e.digest,coalesce(prior.digest,'')
 FROM (SELECT $1::text AS source,least((SELECT min(seq) FROM deliveries WHERE source=$1),(SELECT next_seq FROM rebuilds WHERE source=$1)) AS seq) d
 LEFT JOIN evidence e USING(source,seq)
 LEFT JOIN evidence prior ON prior.source=d.source AND prior.seq=d.seq-1
 WHERE d.seq IS NOT NULL`, source).Scan(&seq, &data.Receipt, &data.Event, &digest, &previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Record{}, false, nil
	}
	if err != nil {
		return domain.Record{}, false, err
	}
	if digest != data.Receipt.Digest || !data.Follows(l.Space, source, seq, previous) {
		return domain.Record{}, false, domain.Corrupt
	}
	return data, true, nil
}

func (l Ledger) Confirm(ctx context.Context, r domain.Record) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		if _, err := (transaction{l.Authority, ctx, tx}).LockSpace(l.Space); err != nil {
			return err
		}
		if err := l.local(ctx, tx); err != nil {
			return err
		}
		head, found, err := l.next(ctx, tx, r.Receipt.Source)
		if err != nil {
			return err
		}
		if !found || r != head {
			return domain.Conflict
		}
		for _, statement := range []string{
			"DELETE FROM deliveries WHERE source=$1 AND seq=$2",
			"DELETE FROM rebuilds WHERE source=$1 AND next_seq=$2 AND through_seq=$2",
			"UPDATE rebuilds SET next_seq=next_seq+1 WHERE source=$1 AND next_seq=$2",
		} {
			if _, err := tx.Exec(ctx, statement, r.Receipt.Source, r.Receipt.Sequence); err != nil {
				return err
			}
		}
		return nil
	})
}

// Rebuild freezes the last sequence once. Retries while the rebuild is
// active leave its progress intact. Later receipts enter the regular queue.
func (l Ledger) Rebuild(ctx context.Context, source string) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		if _, err := (transaction{l.Authority, ctx, tx}).LockSpace(l.Space); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO rebuilds(source,next_seq,through_seq)
  SELECT source,1,max(seq) FROM evidence WHERE source=$1 GROUP BY source
  ON CONFLICT DO NOTHING`, source)
		return err
	})
}
