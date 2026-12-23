// matrix-archive executes a single approved Audit order or verifies a detached
// checkpoint set. It has no HTTP listener and never handles tenant requests.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	"github.com/xiak/matrix/app/service/audit/internal/data/objectlock"
	"github.com/xiak/matrix/app/service/audit/internal/data/postgres"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
	flow "github.com/xiak/matrix/app/service/audit/internal/usecase/archive"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

type installation struct {
	Binding            d.Binding
	Chain              authority.ChainID
	Store              objectlock.Config
	Data, Public, Seed []byte
	Database           string
}

func main() {
	path := flag.String("config", "", "protected installation file")
	order := flag.String("order", "", "approved operation")
	anchor := flag.String("anchor", "", "trusted checkpoint digest")
	output := flag.String("out", "", "new private recovery file")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := run(ctx, *path, *order, *anchor, *output); err != nil {
		// Never log a DSN, object name, SDK response body, event or key.
		var db *pgconn.PgError
		var remote interface{ ErrorCode() string }
		code := "unavailable"
		switch {
		case errors.As(err, &db):
			code = "db " + db.Code
		case errors.As(err, &remote):
			code = "store " + remote.ErrorCode()
		case errors.Is(err, d.ErrDenied), errors.Is(err, d.ErrUnproven), errors.Is(err, d.ErrConflict):
			code = err.Error()
		case errors.Is(err, pgx.ErrNoRows):
			code = "order unavailable"
		}
		fmt.Fprintln(os.Stderr, "archive:", code)
		os.Exit(1)
	}
}
func run(ctx context.Context, path, order, anchor, output string) error {
	raw, err := processconfig.ReadFile(path, 64<<10, true)
	if err != nil {
		return err
	}
	defer clear(raw)
	var c installation
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(&struct{}{}) != io.EOF || c.Chain.Validate() != nil || c.Chain.TenantID() == "" {
		return d.ErrDenied
	}
	defer clear(c.Seed)
	defer clear(c.Data)
	store, err := objectlock.Open(c.Store)
	if err != nil {
		return err
	}
	keys := flow.Custody{Public: c.Public, Data: c.Data}
	if c.Seed != nil {
		if len(c.Seed) != ed25519.SeedSize {
			return d.ErrDenied
		}
		keys.Signer = ed25519.NewKeyFromSeed(c.Seed)
		defer clear(keys.Signer)
	}
	w := flow.Worker{Binding: c.Binding, Chain: c.Chain, Keys: keys, Objects: store}
	if order != "" && anchor == "" && output == "" && c.Database != "" {
		conn, err := pgx.Connect(ctx, c.Database)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		w.Journal = &postgres.Archive{Conn: conn, Chain: c.Chain, Binding: c.Binding}
		receipt, err := w.Run(ctx, order)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(receipt)
	}
	if order != "" || anchor == "" || c.Database != "" || len(c.Seed) != 0 {
		return d.ErrDenied
	}
	var checkpoints []flow.Signed
	input, err := io.ReadAll(io.LimitReader(os.Stdin, (16<<20)+1))
	if err != nil || len(input) > 16<<20 || json.Unmarshal(input, &checkpoints) != nil {
		return d.ErrDenied
	}
	var stage func([]byte) error
	var tmp *os.File
	if output != "" {
		tmp, err = os.CreateTemp(filepath.Dir(output), ".restore-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		defer tmp.Close()
		stage = func(p []byte) error { _, err := tmp.Write(p); return err }
	}
	h, err := w.Restore(ctx, checkpoints, anchor, stage)
	if err != nil {
		return err
	}
	if tmp != nil {
		if err = tmp.Sync(); err != nil {
			return err
		}
		if err = tmp.Close(); err != nil {
			return err
		}
		if err = os.Link(tmp.Name(), output); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		High, Prefix uint64
		Missing      int
	}{h.High, h.Prefix, len(h.Gaps)})
}
