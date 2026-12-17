package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
	"github.com/xiak/matrix/app/service/paas/internal/composition/usecase"
)

type Store struct{ Pool *pgxpool.Pool }

func (s Store) begin(ctx context.Context, a usecase.Scope, write bool) (pgx.Tx, error) {
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	if write {
		opts = pgx.TxOptions{IsoLevel: pgx.ReadCommitted}
	}
	tx, err := s.Pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('matrix.tenant_id',$1,true),set_config('matrix.composition_actor',$2,true)`, a.Account, a.Principal)
	if err == nil && write {
		// Serialize this owner's short revision/slot/receipt decisions. The
		// resource owner separately arbitrates across actors and termination.
		_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", domain.Digest([2]string{a.Account, a.Principal}))
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

func command[T any](ctx context.Context, s Store, c usecase.Command, apply func(pgx.Tx) (T, error)) (value T, err error) {
	if !domain.ID(c.Key) {
		return value, domain.Invalid
	}
	tx, err := s.begin(ctx, c.Scope, true)
	if err != nil {
		return value, err
	}
	defer tx.Rollback(context.Background())
	var digest string
	err = tx.QueryRow(ctx, "SELECT digest,result FROM composition.receipts WHERE action=$1 AND command_key=$2", c.Action, c.Key).Scan(&digest, &value)
	if err == nil {
		if digest != c.Digest {
			return value, domain.ReplayConflict
		}
		return value, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return value, err
	}
	value, err = apply(tx)
	if err != nil {
		var e *pgconn.PgError
		if errors.As(err, &e) && (e.Code == "MX409" || e.Code == "23505" || e.Code == "40001") {
			return value, domain.Conflict
		}
		return value, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO composition.receipts(tenant_id,principal,action,command_key,digest,decision,result)
 VALUES($1,$2,$3,$4,$5,$6,$7)`, c.Account, c.Principal, c.Action, c.Key, c.Digest, c.Decision, value)
	if err != nil {
		return value, err
	}
	return value, tx.Commit(ctx)
}

const latest = `SELECT DISTINCT ON (environment) record FROM composition.revisions
 WHERE project=$1 AND system_id=$2 ORDER BY environment,revision DESC LIMIT 33`

func records(ctx context.Context, tx pgx.Tx, project, system string) ([]usecase.Environment, error) {
	rows, err := tx.Query(ctx, latest, project, system)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []usecase.Environment
	for rows.Next() {
		e := usecase.Environment{Bindings: []domain.Binding{}}
		if err = rows.Scan(&e.Record); err != nil {
			return nil, err
		}
		result = append(result, e)
	}
	if len(result) > 32 {
		return nil, domain.Conflict
	}
	return result, rows.Err()
}
func (s Store) Save(ctx context.Context, c usecase.Command, rec usecase.Record) (usecase.Record, error) {
	return command(ctx, s, c, func(tx pgx.Tx) (usecase.Record, error) {
		d := rec.Design
		envs, err := records(ctx, tx, d.Project, d.System)
		if err != nil {
			return rec, err
		}
		all := make([]domain.Design, len(envs))
		for i, e := range envs {
			all[i] = e.Design
		}
		if err = domain.CheckRevision(d, all); err != nil {
			return rec, err
		}
		var busy bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM managedservice.consumer_bindings
   WHERE project=$1 AND system_id=$2 AND environment=$3 AND state<>'RELEASED')`, d.Project, d.System, d.Environment).Scan(&busy)
		if err != nil {
			return rec, err
		}
		if busy {
			return rec, domain.Conflict
		}
		_, err = tx.Exec(ctx, `INSERT INTO composition.revisions(tenant_id,principal,project,system_id,environment,revision,record)
   VALUES($1,$2,$3,$4,$5,$6,$7)`, c.Account, c.Principal, d.Project, d.System, d.Environment, d.Revision, rec)
		return rec, err
	})
}

const columns = `id,namespace,project,system_id,environment,revision,unit,input,installation_id,expected_version,node,state,binding_version,sealed`

func binding(row pgx.Row) (b domain.Binding, err error) {
	err = row.Scan(&b.ID, &b.Namespace, &b.Project, &b.System, &b.Environment, &b.Revision, &b.Unit, &b.Input, &b.Resource, &b.Version, &b.Node, &b.State, &b.VersionNumber, &b.Sealed)
	b.User = b.ID
	return b, err
}

func (s Store) Load(ctx context.Context, a usecase.Scope, project, system string) ([]usecase.Environment, error) {
	tx, err := s.begin(ctx, a, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	envs, err := records(ctx, tx, project, system)
	if err != nil {
		return nil, err
	}
	if len(envs) == 0 {
		return nil, domain.Unavailable
	}
	rows, err := tx.Query(ctx, "SELECT "+columns+` FROM managedservice.consumer_bindings
 WHERE project=$1 AND system_id=$2 ORDER BY environment,unit,input,id`, project, system)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		b, err := binding(rows)
		if err != nil {
			return nil, err
		}
		for i := range envs {
			if envs[i].Design.Environment == b.Environment && envs[i].Design.Revision == b.Revision {
				envs[i].Bindings = append(envs[i].Bindings, b)
				break
			}
		}
	}
	return envs, rows.Err()
}

func (s Store) Acquire(ctx context.Context, c usecase.Command, r domain.Claim) (domain.Binding, error) {
	return command(ctx, s, c, func(tx pgx.Tx) (domain.Binding, error) {
		var raw [15]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return domain.Binding{}, err
		}
		id := "b" + hex.EncodeToString(raw[:])
		n := r.Source
		namespace := "m" + domain.Digest([5]string{c.Account, c.Principal, r.Project, r.System, r.Environment})[7:31]
		return binding(tx.QueryRow(ctx, `INSERT INTO managedservice.consumer_bindings
   (tenant_id,principal,project,system_id,environment,revision,unit,input,id,installation_id,
    expected_version,offering,engine,region,node,shared,workload_key,source,shape,namespace)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) RETURNING `+columns,
			c.Account, c.Principal, r.Project, r.System, r.Environment, r.Revision, r.Unit, r.Input, id, r.Resource,
			r.Version, n.Offering, n.Version, r.Region, n.Key, n.Shared, r.Consumer.WorkloadKey, n.Source, n.Shape, namespace))
	})
}

func (s Store) Release(ctx context.Context, c usecase.Command, r domain.Release) (domain.Binding, error) {
	return command(ctx, s, c, func(tx pgx.Tx) (domain.Binding, error) {
		b, err := binding(tx.QueryRow(ctx, "SELECT "+columns+" FROM managedservice.request_consumer_release($1,$2,$3,$4)", r.ID, r.Project, r.System, r.ExpectedVersion))
		if errors.Is(err, pgx.ErrNoRows) {
			return b, domain.Conflict
		}
		return b, err
	})
}
