package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceobservation"
)

// Request and response are separate, short transactions. No database
// connection is held open across a provider call or browser round trip.
func (r *ControlPlaneRepository) LookupRepositories(ctx context.Context, c devops.SourceConnection, q domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error) {
	var result domain.RepositoryObservation
	var observed time.Time
	if devops.ValidateSourceConnection(c) != nil || !q.Valid(c.Metadata.ID) {
		return result, observed, errors.New("invalid repository lookup")
	}
	body, err := json.Marshal(q)
	if err != nil {
		return result, observed, err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	ticket := hex.EncodeToString(nonce[:])
	tenant := c.Metadata.Scope.TenantID
	limit, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	var queued bool
	if err = r.withinTenantTransaction(limit, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(limit, "SELECT delivery.request_repositories($1,$2,$3,$4)", ticket, c.Metadata.ID, c.Metadata.ResourceVersion, body).Scan(&queued)
	}); err != nil {
		return result, observed, err
	}
	if !queued {
		return domain.RepositoryObservation{Status: domain.SourceChanged}, observed, nil
	}
	defer func() {
		if !queued {
			return
		}
		// Cancel before the observer picks up abandoned work. Expiry protects
		// against API crashes and failed cancellations.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = r.withinTenantTransaction(cleanup, tenant, func(tx pgx.Tx) error {
			_, e := tx.Exec(cleanup, "SELECT * FROM delivery.take_repository_lookup($1,true)", ticket)
			return e
		})
	}()
	timer := time.NewTicker(125 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-limit.Done():
			return result, observed, limit.Err()
		case <-timer.C:
		}
		var doc []byte
		err = r.withinTenantTransaction(limit, tenant, func(tx pgx.Tx) error {
			e := tx.QueryRow(limit, "SELECT * FROM delivery.take_repository_lookup($1,false)", ticket).Scan(&observed, &doc)
			if errors.Is(e, pgx.ErrNoRows) {
				return nil
			}
			return e
		})
		if err != nil {
			return result, observed, err
		}
		if doc == nil {
			continue
		}
		queued = false
		if err = decodeDocument("repository lookup", doc, &result); err != nil {
			return result, observed, err
		}
		return result, observed.UTC(), nil
	}
}

func (r *SourceObservationRepository) ClaimLookup(ctx context.Context) (sourceobservation.Lookup, bool, error) {
	var claim sourceobservation.Lookup
	var c, q []byte
	err := r.pool.QueryRow(ctx, "SELECT * FROM delivery.claim_repository_lookup()").Scan(&claim.Scope.TenantID, &claim.Ticket, &claim.Version, &c, &q)
	if errors.Is(err, pgx.ErrNoRows) {
		return claim, false, nil
	}
	if err == nil {
		err = decodeDocument("SourceConnection", c, &claim.Source)
	}
	if err == nil {
		err = decodeDocument("repository lookup", q, &claim.Request)
	}
	return claim, err == nil, err
}

func (r *SourceObservationRepository) ReplyLookup(ctx context.Context, work sourceobservation.Lookup, reply domain.RepositoryObservation) error {
	raw, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx, "SELECT delivery.reply_repository_lookup($1,$2,$3)", work.Scope.TenantID, work.Ticket, raw)
	return err
}

// GitLabGrant reads or conditionally replaces an encrypted grant using
// only a claimed discovery ticket. No provider token reaches the API.
func (r *SourceObservationRepository) GitLabGrant(ctx context.Context, tenant devops.TenantID, ticket string, expected *int64, sealed []byte) (int64, []byte, error) {
	var revision int64
	var blob []byte
	err := r.pool.QueryRow(ctx, "SELECT * FROM delivery.access_gitlab_grant($1,$2,$3,$4)", tenant, ticket, expected, sealed).Scan(&revision, &blob)
	return revision, blob, err
}
