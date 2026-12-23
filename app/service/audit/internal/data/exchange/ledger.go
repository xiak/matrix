// Package exchange persists the optional exchange and the first read-only
// recipient. The pool owns no credentials for IAM, PaaS, DevOps or Audit.
package exchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
	usecase "github.com/xiak/matrix/app/service/audit/internal/usecase/exchange"
)

type Ledger struct {
	Pool *pgxpool.Pool
	mu   sync.Mutex
	busy map[string]int
}

// The optional pool has three connections per instance. One hot scope
// cannot occupy the last connection. No permit spans a network handoff.
func (l *Ledger) enter(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy == nil {
		l.busy = make(map[string]int)
	}
	if l.busy[key] >= 2 {
		return false
	}
	l.busy[key]++
	return true
}
func (l *Ledger) leave(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.busy[key]--
	if l.busy[key] == 0 {
		delete(l.busy, key)
	}
}

// Scope is a tuple, even if either component contains punctuation.
func scope(p domain.Principal) string {
	b, _ := json.Marshal([2]string{p.Installation, p.Tenant})
	return string(b)
}

const current = `current_setting('matrix.exchange_scope')`

func (l *Ledger) within(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, fn func(pgx.Tx, domain.Grant) error) error {
	key := scope(p)
	if !l.enter(key) {
		return domain.ErrLimited
	}
	defer l.leave(key)
	return pgx.BeginFunc(ctx, l.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('matrix.exchange_scope',$1,true),set_config('statement_timeout','3s',true),set_config('lock_timeout','2s',true)`, key); err != nil {
			return err
		}
		var g domain.Grant
		err := tx.QueryRow(ctx, `SELECT operate,approve,replay FROM exchange.grants
        WHERE scope=`+current+` AND principal=$1 AND pg_has_role(current_user,'matrix_exchange_runtime','MEMBER')
          AND NOT has_table_privilege(current_user,'exchange.grants','INSERT,UPDATE,DELETE,TRUNCATE')
          AND NOT EXISTS(
            SELECT FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls OR rolcreaterole))`, p.User).Scan(&g.Operate, &g.Approve, &g.Replay)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrForbidden
		}
		if err != nil {
			return err
		}
		if !g.Allows(r.Command) {
			return domain.ErrForbidden
		}
		return fn(tx, g)
	})
}

func load(ctx context.Context, tx pgx.Tx, r auditv1.ExchangeRequest, lock bool) (domain.Subscription, error) {
	var s domain.Subscription
	query := `SELECT alias::text,state,revision,owner_id,reviewer,event_type,prefix,position,transport,route_epoch,route_digest,requires_inbox,rate
 FROM exchange.subscriptions s JOIN exchange.sources USING(scope,producer)
 WHERE scope=` + current + ` AND producer=$1 AND subscription=$2`
	if lock {
		query += " FOR UPDATE OF s"
	}
	err := tx.QueryRow(ctx, query, r.Producer, domain.Name(r)).Scan(&s.Alias, &s.State, &s.Revision, &s.Owner, &s.Reviewer, &s.EventType, &s.SubjectPrefix, &s.Position, &s.Route.ID, &s.Route.Epoch, &s.Route.Digest, &s.Route.Durable, &s.Rate)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Subscription{State: "UNREGISTERED", Rate: domain.DefaultRate}, nil
	}
	return s, err
}

func (l *Ledger) Current(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest) (domain.Subscription, error) {
	var s domain.Subscription
	err := l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		var err error
		s, err = load(ctx, tx, r, false)
		return err
	})
	return s, err
}

func (l *Ledger) Commit(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, digest string, head uint64, batch usecase.Batch, routes []auditv1.ExchangeRoute) (uint64, error) {
	var generation uint64
	var conflict bool
	err := l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		if r.Command == "register" {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(`+current+`||$1, 0))`, r.Producer); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO exchange.sources(scope,producer) VALUES(`+current+`,$1) ON CONFLICT DO NOTHING`, r.Producer); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO exchange.subscriptions(scope,producer,subscription)
      SELECT `+current+`,$1,$2 WHERE (SELECT count(*) FROM exchange.subscriptions WHERE scope=`+current+` AND producer=$1)<$3
      ON CONFLICT DO NOTHING`, r.Producer, domain.Name(r), domain.MaxSubscriptions); err != nil {
				return err
			}
		}
		s, err := load(ctx, tx, r, true)
		if err != nil {
			return err
		}
		if r.Command == "register" && s.Alias == "" {
			return domain.ErrLimited
		}
		var prior, outcome string
		err = tx.QueryRow(ctx, `SELECT digest,outcome FROM exchange.commands WHERE scope=`+current+` AND principal=$1 AND request_id=$2`, p.User, r.RequestID).Scan(&prior, &outcome)
		if err == nil {
			if prior != digest || outcome == "QUARANTINED" {
				return domain.ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err = s.CheckRoute(r, routes); err != nil {
			return err
		}
		next, err := s.Apply(p.User, r, head)
		if err != nil {
			return err
		}
		replayID := r.ReplayID
		switch r.Command {
		case "verify", "preview", "approve", "activate", "resume":
			if err = verifyTarget(ctx, tx); err != nil {
				return err
			}
		case "collect":
			if batch.Start != s.Position || batch.Through < batch.Start {
				return domain.ErrConflict
			}
			for _, event := range batch.Events {
				if event.Source != "urn:matrix:source:"+s.Alias || domain.Producer(event.Type) != r.Producer {
					return domain.ErrForbidden
				}
				matched := s.Matches(event)
				err = accept(ctx, tx, r, event, matched)
				if errors.Is(err, domain.ErrConflict) {
					next.State = "QUARANTINED"
					next.Revision++
					conflict = true
					break
				}
				if err != nil {
					return err
				}
			}
			if !conflict {
				next.Position = batch.Through
			}
		case "requestRedrive", "approveRedrive", "redrive", "send":
			generation, err = claim(ctx, tx, p, r)
			if err != nil {
				return err
			}
		case "startReplay", "advanceReplay", "cancelReplay":
			replayID, err = rebuild(ctx, tx, p, r)
			if err != nil {
				return err
			}
		case "reconcile":
			if err = resolve(ctx, tx, r, 0); err != nil {
				return err
			}
		}
		if next != s {
			if _, err = tx.Exec(ctx, `UPDATE exchange.subscriptions SET state=$2,revision=$3,owner_id=$4,reviewer=$5,event_type=$6,prefix=$7,position=$8,transport=$9,rate=$10,route_epoch=$12,route_digest=$13,requires_inbox=$14
            WHERE scope=`+current+` AND producer=$1 AND subscription=$11`, r.Producer, next.State, next.Revision, next.Owner, next.Reviewer, next.EventType, next.SubjectPrefix, int64(next.Position), next.Route.ID, next.Rate, domain.Name(r), next.Route.Epoch, next.Route.Digest, next.Route.Durable); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO exchange.commands(scope,principal,request_id,producer,decision,command,revision,digest,outcome,subscription,delivery,replay_id)
        VALUES(`+current+`,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, p.User, r.RequestID, r.Producer, p.Decision, r.Command, int64(next.Revision), digest, next.State, domain.Name(r), r.DeliveryID, replayID)
		return err
	})
	if err != nil {
		return 0, err
	}
	if conflict {
		return 0, domain.ErrConflict
	}
	return generation, nil
}

func accept(ctx context.Context, tx pgx.Tx, r auditv1.ExchangeRequest, e auditv1.ExchangeEvent, matched bool) error {
	data, err := json.Marshal(e)
	if err != nil || len(data) > 65536 {
		return domain.ErrConflict
	}
	hash := sha256.Sum256(data)
	tag, err := tx.Exec(ctx, `INSERT INTO exchange.accepted(scope,producer,event_id,content,digest)
    VALUES(`+current+`,$1,$2,$3,$4) ON CONFLICT DO NOTHING`, r.Producer, e.ID, data, hex.EncodeToString(hash[:]))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var same bool
		if err = tx.QueryRow(ctx, `SELECT content=$3 AND digest=$4 FROM exchange.accepted
        WHERE scope=`+current+` AND producer=$1 AND event_id=$2`, r.Producer, e.ID, data, hex.EncodeToString(hash[:])).Scan(&same); err != nil {
			return err
		}
		if !same {
			return domain.ErrConflict
		}
	}
	if matched {
		_, err = tx.Exec(ctx, `INSERT INTO exchange.deliveries(scope,producer,event_id,revision,subscription)
        VALUES(`+current+`,$1,$2,$3,$4) ON CONFLICT(scope,producer,subscription,event_id) DO NOTHING`, r.Producer, e.ID, int64(r.Revision), domain.Name(r))
	}
	return err
}

func (l *Ledger) Status(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest) (auditv1.ExchangeStatus, error) {
	out := auditv1.ExchangeStatus{TenantID: auditv1.TenantID(p.Tenant), Producer: r.Producer, Subscription: domain.Name(r), Subscriptions: []string{}, Deliveries: []auditv1.ExchangeDelivery{}}
	err := l.within(ctx, p, r, func(tx pgx.Tx, g domain.Grant) error {
		s, err := load(ctx, tx, r, false)
		if err != nil {
			return err
		}
		out.RatePerSecond, out.CanReplay = s.Rate, g.Replay
		if domain.ValidRoute(s.Route) {
			out.Route = &s.Route
		}
		if err = tx.QueryRow(ctx, `SELECT ARRAY(SELECT subscription FROM exchange.subscriptions
        WHERE scope=`+current+` AND producer=$1 ORDER BY subscription)`, r.Producer).Scan(&out.Subscriptions); err != nil {
			return err
		}
		if g.Replay {
			out.Replay, err = replayStatus(ctx, tx, p, r, s)
			if err != nil {
				return err
			}
		}
		out.Revision, out.State = s.Revision, s.State
		out.CanApprove, out.CanOperate = g.Approve && s.Owner != p.User, g.Operate
		if s.Alias != "" {
			out.Source = "urn:matrix:source:" + s.Alias
		}
		if s.EventType != "" {
			out.EventType, out.SubjectPrefix, out.Destination = s.EventType, s.SubjectPrefix, domain.Destination
		}
		rows, err := tx.Query(ctx, `SELECT d.id::text,d.state,coalesce(d.receipt::text,''),a.content,a.digest,d.attempts,d.failure,d.retry_at,
        CASE WHEN d.approved_revision=$4 AND d.approval_until>clock_timestamp()
             THEN CASE WHEN d.approver<>'' THEN 'APPROVED' ELSE 'REQUESTED' END ELSE '' END,
        d.requester<>$5,d.requester=$5
        FROM exchange.deliveries d JOIN exchange.accepted a USING(scope,producer,event_id)
        WHERE d.scope=`+current+` AND d.producer=$1 AND d.subscription=$3 AND ($2='' OR d.id::text=$2)
        ORDER BY CASE d.state WHEN 'UNKNOWN' THEN 0 WHEN 'PENDING' THEN 1 WHEN 'DEAD' THEN 2 ELSE 3 END,d.enqueued_at,d.id LIMIT 26`, r.Producer, r.DeliveryID, domain.Name(r), int64(s.Revision), p.User)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(out.Deliveries) == 25 {
				out.More = true
				break
			}
			var item auditv1.ExchangeDelivery
			var data []byte
			var digest string
			if err = rows.Scan(&item.ID, &item.State, &item.Receipt, &data, &digest, &item.Attempts, &item.Failure, &item.RetryAt, &item.Redrive, &item.CanApproveRedrive, &item.CanRedrive); err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != digest || json.Unmarshal(data, &item.Event) != nil || item.Event.Source != out.Source || item.Event.Type != s.EventType {
				return domain.ErrConflict
			}
			item.CanRedrive = g.Operate && item.Redrive == "APPROVED" && item.CanRedrive
			item.CanApproveRedrive = g.Approve && item.Redrive == "REQUESTED" && item.CanApproveRedrive
			out.Deliveries = append(out.Deliveries, item)
		}
		return rows.Err()
	})
	return out, err
}
