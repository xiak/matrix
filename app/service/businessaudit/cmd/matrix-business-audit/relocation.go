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
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/exchange"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

type relocation struct {
	Link        *exchange.Link `json:"link,omitempty"`
	From        string         `json:"from"`
	To          string         `json:"to"`
	Reservation string         `json:"reservation"`
	Projection  elk.Config     `json:"projection"`
	Query       *elk.Access    `json:"query,omitempty"`
}

func (w workspace) binding() (string, error) {
	r := w.Relocation
	if r == nil {
		return "", nil
	}
	if r.Link != nil {
		box, err := w.mailbox()
		if err != nil {
			return "", err
		}
		return box.Binding(), nil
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
		Route       string `json:"route,omitempty"`
		Basis       string `json:"basis,omitempty"`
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
	if r.Link != nil {
		basis, err := hex.DecodeString(request.Basis)
		if request.Route != authority.Route || err != nil || len(basis) != 32 {
			return domain.Denied
		}
		authority.Basis = request.Basis
	} else if request.Route != "" || request.Basis != "" {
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

func (w workspace) mailbox() (exchange.Mailbox, error) {
	r := w.Relocation
	if len(w.Sources) != 1 || w.Projection == nil || w.Projection.Shared == nil || w.Projection.Shared.Space != w.ID ||
		r.Query != nil || r.Projection != (elk.Config{}) || w.Plan.Tier == "" ||
		!w.Plan.PermitsSearch(true, true) {
		return exchange.Mailbox{}, domain.Invalid
	}
	return r.Link.Open(r.From, r.To, r.Reservation, w.ID, w.Sources[0].ID, w.Projection.Index, w.Plan.Revision, w.Review != nil)
}

// The regional receiver is not an intake or an operator. Its protected
// file contains neither the source's credentials nor a database login.
func receive(ctx context.Context, raw []byte) error {
	var r struct {
		Link        exchange.Link `json:"link"`
		Projection  elk.Config    `json:"projection"`
		Query       *elk.Access   `json:"query,omitempty"`
		From        string        `json:"from"`
		To          string        `json:"to"`
		Space       string        `json:"space"`
		Source      string        `json:"source"`
		Revision    string        `json:"revision"`
		Reservation string        `json:"reservation"`
	}
	if contractjson.DecodeObjectBytes(raw, 1<<20, &r) != nil || r.Projection.Shared == nil || r.Projection.Shared.Space != r.Space || env("PROVISION_DSN_FILE") != "" || env("CHANGE_FILE") != "" {
		return domain.Denied
	}
	q := r.Projection.Shared
	for _, key := range []string{r.Projection.Ingest.Password, r.Projection.Verify.Password, q.Key, q.Append.Password, q.Transfer.Password} {
		if r.Link.Key == key {
			return domain.Denied
		}
	}
	b, err := r.Link.Open(r.From, r.To, r.Reservation, r.Space, r.Source, r.Projection.Index, r.Revision, r.Query != nil)
	if err != nil {
		return err
	}
	projection, err := elk.New(r.Projection)
	if err != nil {
		return err
	}
	defer projection.Close()
	worker := usecase.Replica{Space: r.Space, Stream: r.Source, Index: projection, Search: projection, Complete: projection.Complete, Check: func(ctx context.Context) error { return projection.CheckAccess(ctx, r.Query) }}
	if r.Query != nil {
		if r.Link.Key == r.Query.Password {
			return domain.Denied
		}
		worker.Search, err = projection.Reader(*r.Query)
		if err != nil {
			return err
		}
	}
	return b.Receive(ctx, worker.Apply)
}
