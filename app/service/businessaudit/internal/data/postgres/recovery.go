package postgres

import (
	"context"
	"encoding/hex"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Opt in only during explicit provisioning. Never adopt or truncate an
// unrelated ledger. This column is not installed on ordinary workspaces.
func prepareRecovery(ctx context.Context, tx pgx.Tx, role, binding string, fresh bool) error {
	if b, e := hex.DecodeString(binding); e != nil || len(b) != 32 {
		return domain.Invalid
	}
	if fresh {
		if _, err := tx.Exec(ctx, "ALTER TABLE workspace ADD COLUMN site_state jsonb"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE workspace SET site_state=$1", domain.Recovery{Binding: binding, Term: 1}); err != nil {
			return err
		}
	}
	var same bool
	if err := tx.QueryRow(ctx, "SELECT site_state->>'binding'=$1 AND projection_move IS NULL FROM workspace", binding).Scan(&same); err != nil || !same {
		return domain.Denied
	}
	_, err := tx.Exec(ctx, "GRANT UPDATE(site_state) ON workspace TO "+role)
	return err
}

func (l Ledger) lockedRecovery(ctx context.Context, fn func(transaction, domain.Plan, domain.Recovery) error) error {
	if l.Authority.Recovery == "" {
		return domain.Denied
	}
	return l.within(ctx, func(tx pgx.Tx) error {
		t := transaction{l.Authority, ctx, tx}
		plan, err := t.LockSpace(l.Space)
		if err != nil {
			return err
		}
		var s domain.Recovery
		if err := tx.QueryRow(ctx, "SELECT site_state FROM workspace").Scan(&s); err != nil {
			return err
		}
		if s.Binding != l.Authority.Recovery || s.Term <= 0 || s.Through < 0 {
			return domain.Corrupt
		}
		return fn(t, plan, s)
	})
}

func (l Ledger) RecoveryState(ctx context.Context) (s domain.Recovery, err error) {
	err = l.lockedRecovery(ctx, func(_ transaction, _ domain.Plan, current domain.Recovery) error { s = current; return nil })
	return
}

func (l Ledger) Publish(ctx context.Context, source string, before, next domain.Recovery) error {
	return l.lockedRecovery(ctx, func(t transaction, _ domain.Plan, s domain.Recovery) error {
		if s != before || next.Binding != s.Binding || next.Term < s.Term || next.Term-s.Term > 1 || next.Through < s.Through {
			return domain.Conflict
		}
		return t.publish(source, next)
	})
}

func (t transaction) publish(source string, next domain.Recovery) error {
	if next.Through == 0 {
		if next.Digest != "" {
			return domain.Corrupt
		}
	} else if !matchesHead(t.ctx, t.tx, source, domain.ProjectionReply{Count: next.Through, Digest: next.Digest}) {
		return domain.Corrupt
	}
	if _, err := t.tx.Exec(t.ctx, "DELETE FROM deliveries WHERE source=$1 AND seq<=$2", source, next.Through); err != nil {
		return err
	}
	_, err := t.tx.Exec(t.ctx, "UPDATE workspace SET site_state=$1", next)
	return err
}

// This transaction commits before any remote projection or acknowledgement.
// Existing receipts are immutable. A divergent prefix cannot be repaired by
// overwriting an old site. Re-evaluate permissions and quotas at receipt time.
func (l Ledger) Restore(ctx context.Context, source domain.Source, term int64, rows []domain.Record) error {
	if source.Space != l.Space || !domain.ValidID(source.ID) {
		return domain.Denied
	}
	if _, err := domain.Inspect(source.Space, source.ID, rows, nil); err != nil {
		return err
	}
	return l.lockedRecovery(ctx, func(t transaction, p domain.Plan, s domain.Recovery) error {
		if term < s.Term || !s.Covers(rows) {
			return domain.Conflict
		}
		// Compare every retained value, including the unconfirmed tail of an
		// interrupted batch. A head digest by itself cannot detect a bad payload.
		saved, err := t.tx.Query(ctx, "SELECT seq,source,space,event_id,digest,payload,receipt FROM evidence ORDER BY seq")
		if err != nil {
			return err
		}
		defer saved.Close()
		n := 0
		for saved.Next() {
			var seq int64
			var stream, space, id, digest string
			var record domain.Record
			if err := saved.Scan(&seq, &stream, &space, &id, &digest, &record.Event, &record.Receipt); err != nil {
				return err
			}
			if n >= len(rows) || seq != int64(n+1) || stream != source.ID || space != source.Space || id != record.Receipt.EventID || digest != record.Receipt.Digest || record != rows[n] {
				return domain.Corrupt
			}
			n++
		}
		if err := saved.Err(); err != nil {
			return err
		}
		if int64(n) < s.Through {
			return domain.Corrupt
		}
		for _, r := range rows[n:] {
			h, err := t.Head(source.ID, r.Receipt.Received)
			if err != nil {
				return err
			}
			v, err := domain.Accept(source, p, h, nil, r.Event, r.Receipt.Received)
			if err != nil || v != r.Receipt {
				return domain.Conflict
			}
			if err = t.Append(r.Event, v); err != nil {
				return err
			}
		}
		s.Term = term
		_, err = t.tx.Exec(ctx, "UPDATE workspace SET site_state=$1", s)
		return err
	})
}

func (l Ledger) ConfirmSite(ctx context.Context, stream string, p domain.ProjectionReply) error {
	return l.lockedRecovery(ctx, func(t transaction, _ domain.Plan, s domain.Recovery) error {
		if p.Failed || s.Term != p.Epoch || s.Through > p.Count {
			return domain.Conflict
		}
		s.Through, s.Digest = p.Count, p.Digest
		return t.publish(stream, s)
	})
}
