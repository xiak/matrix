package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

type relocation struct {
	From        string      `json:"from"`
	To          string      `json:"to"`
	Reservation string      `json:"reservation"`
	Projection  elk.Config  `json:"projection"`
	Query       *elk.Access `json:"query,omitempty"`
}

func (w workspace) binding() (string, error) {
	r := w.Relocation
	if r == nil {
		return "", nil
	}
	a, b := w.Projection, r.Projection
	id, err := hex.DecodeString(r.Reservation)
	if err != nil || len(id) != 32 || !domain.ValidID(r.From) || !domain.ValidID(r.To) || r.From == r.To ||
		a == nil || a.Shared == nil || b.Shared == nil || a.Shared.Space != w.ID || b.Shared.Space != w.ID ||
		a.Index != b.Index || a.Shared.Transit == b.Shared.Transit || a.Search == b.Search || a.Input == b.Input ||
		(w.Review == nil) != (r.Query == nil) {
		return "", domain.Invalid
	}
	// Bind the sites and workspace independently of rotatable passwords.
	raw, _ := json.Marshal([]string{w.ID, r.Reservation, r.From, r.To, a.Index, a.Shared.Transit, b.Shared.Transit, a.Search, b.Search, a.Input, b.Input})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

func (w workspace) relocate(ctx context.Context, db *pgxpool.Pool, authority postgres.Authority) error {
	var request struct {
		From        string `json:"from"`
		To          string `json:"to"`
		Reservation string `json:"reservation"`
		Revision    string `json:"revision"`
		Epoch       int64  `json:"epoch"`
	}
	r := w.Relocation
	if r == nil || contractjson.DecodeObject(os.Stdin, 2048, &request) != nil || request.From != r.From || request.To != r.To ||
		request.Reservation != r.Reservation || request.Revision != w.Plan.Revision || request.Epoch < 1 {
		return domain.Denied
	}
	op := postgres.Operator{Admin: db, Authority: authority}
	for {
		state, err := op.Relocate(ctx, w.ID, request.Revision, request.Epoch)
		if err != nil {
			return err
		}
		if state == "aborted" || state == "committed" {
			_, err = fmt.Fprintln(os.Stdout, state)
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (w workspace) relocationWorker(l postgres.Ledger, primary, target *elk.Projection, keys map[string]bool) (usecase.Relocation, error) {
	r := w.Relocation
	b := r.Projection
	secrets := []string{b.Shared.Key, b.Shared.Transfer.Password, b.Shared.Append.Password, b.Ingest.Password, b.Verify.Password}
	if r.Query != nil {
		secrets = append(secrets, r.Query.Password)
	}
	var m usecase.Relocation
	for _, k := range secrets {
		if keys[k] {
			return m, domain.Invalid
		}
		keys[k] = true
	}
	m = usecase.Relocation{Space: w.ID, Store: l, Origin: primary, Target: target, Primary: primary, Replica: target, Complete: target.Complete, Check: func(ctx context.Context) error { return target.CheckAccess(ctx, r.Query) }}
	if r.Query != nil {
		reader, err := target.Reader(*r.Query)
		if err != nil {
			return m, err
		}
		m.Replica = reader
	}
	for _, s := range w.Sources {
		m.Sources = append(m.Sources, s.ID)
	}
	return m, nil
}
