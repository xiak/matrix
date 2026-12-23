// matrix-archive signs approved orders, publishes protected objects or
// verifies detached checkpoints. It never handles tenant requests.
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
	ReplicaTarget      string
	Binding            d.Binding
	Chain              authority.ChainID
	Store              objectlock.Config
	Standby            *objectlock.Config
	Data, Public, Seed []byte
	Database           string
	History            []flow.Generation
}

func main() {
	path := flag.String("config", "", "protected installation file")
	order := flag.String("order", "", "approved operation")
	anchor := flag.String("anchor", "", "trusted checkpoint digest")
	output := flag.String("out", "", "new private recovery file")
	mode := flag.String("mode", "sign", "sign, follow, publish, maintain, backup, import or replica")
	source := flag.String("source", "", "portable archive file")
	expected := flag.String("expected", "", "independently retained package or replica index digest")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if *mode == "publish" || *mode == "follow" {
		ctx = context.Background()
	}
	if err := run(ctx, *path, *order, *anchor, *output, *mode, *source, *expected); err != nil {
		// Never log a DSN, object name, SDK response body, event or key.
		var db *pgconn.PgError
		var remote interface{ ErrorCode() string }
		code := "unavailable"
		switch {
		case errors.As(err, &db):
			code = "db " + db.Code
		case errors.Is(err, d.ErrOffline):
			code = d.ErrOffline.Error()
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
func run(ctx context.Context, path, order, anchor, output, mode, source, expected string) error {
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
	primary, err := objectlock.Open(c.Store)
	if err != nil {
		return err
	}
	var store flow.Vault = primary
	var sites *flow.Mirror
	if c.Standby != nil {
		if c.Store.Endpoint == c.Standby.Endpoint || mode == "import" || mode == "replica" {
			return d.ErrDenied
		}
		secondary, err := objectlock.Open(*c.Standby)
		if err != nil {
			return err
		}
		sites = flow.NewMirror(primary, secondary)
		if sites.Target() == "" || c.Binding.Target != sites.Target() {
			return d.ErrDenied
		}
		store = sites
	}
	keys := flow.Custody{Public: c.Public, Data: c.Data}
	if c.Seed != nil {
		if len(c.Seed) != ed25519.SeedSize {
			return d.ErrDenied
		}
		keys.Signer = ed25519.NewKeyFromSeed(c.Seed)
		defer clear(keys.Signer)
	}
	w := flow.Worker{Binding: c.Binding, Chain: c.Chain, Keys: keys, Objects: store, History: c.History}
	if mode == "publish" || mode == "maintain" {
		if c.Data != nil || c.Seed != nil || c.Database == "" || len(c.Public) != ed25519.PublicKeySize || !c.Binding.Valid() || c.Binding.Target != store.Target() || order != "" || anchor != "" || output != "" {
			return d.ErrDenied
		}
		for _, g := range c.History {
			if g.Data != nil {
				return d.ErrDenied
			}
		}
		pub := flow.Publisher{Public: c.Public, Binding: c.Binding, Objects: store}
		maintain := func(ctx context.Context) error {
			conn, err := pgx.Connect(ctx, c.Database)
			if err != nil {
				return err
			}
			defer conn.Close(context.Background())
			report, err := pub.Maintain(ctx, store, &postgres.Archive{Conn: conn, Binding: c.Binding}, c.History)
			if err != nil {
				return err
			}
			if mode == "maintain" {
				return json.NewEncoder(os.Stdout).Encode(report)
			}
			return nil
		}
		if mode == "maintain" {
			return maintain(ctx)
		}
		conn, err := pgx.Connect(ctx, c.Database)
		if err != nil {
			return err
		}
		defer conn.Close(context.Background())
		queue := &postgres.Archive{Conn: conn, Binding: c.Binding}
		if err = queue.Own(ctx, mode); err != nil {
			return err
		}
		var replication func(context.Context) error
		if c.Standby != nil {
			replication = func(ctx context.Context) error {
				reader, err := pgx.Connect(ctx, c.Database)
				if err != nil {
					return err
				}
				defer reader.Close(context.Background())
				return pub.Replicate(ctx, &postgres.Archive{Conn: reader, Binding: c.Binding}, c.History, sites)
			}
		}
		return pub.Serve(ctx, queue, maintain, replication)
	}
	if mode != "import" && source != "" || mode != "replica" && mode != "import" && expected != "" {
		return d.ErrDenied
	}
	if mode == "follow" {
		if order != "" || anchor != "" || output != "" || c.Database == "" || !c.Binding.Valid() || !keys.Valid(c.Binding, true) || store.Target() != c.Binding.Target {
			return d.ErrDenied
		}
		for _, g := range c.History {
			if g.Data != nil {
				return d.ErrDenied
			}
		}
		conn, err := pgx.Connect(ctx, c.Database)
		if err != nil {
			return err
		}
		defer conn.Close(context.Background())
		queue := &postgres.Archive{Conn: conn, Binding: c.Binding, Chain: c.Chain}
		if err = queue.Own(ctx, mode); err != nil {
			return err
		}
		w.Journal = queue
		enc := json.NewEncoder(os.Stdout)
		return w.Follow(ctx, queue, func(s flow.Signed) error { return enc.Encode(s) })
	}
	if mode != "sign" && mode != "import" && mode != "backup" && mode != "replica" || mode != "sign" && order != "" {
		return d.ErrDenied
	}
	if order != "" && anchor == "" && output == "" && c.Database != "" {
		for _, g := range c.History {
			if g.Data != nil {
				return d.ErrDenied
			}
		}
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
	var index flow.ReplicaIndex
	if mode == "import" {
		if c.Data != nil || output == "" || source == "" {
			return d.ErrDenied
		}
		for _, g := range c.History {
			if g.Data != nil {
				return d.ErrDenied
			}
		}
		file, err := os.Open(source)
		if err != nil {
			return err
		}
		defer file.Close()
		index, err = w.Import(ctx, store, c.ReplicaTarget, file, expected, anchor)
		if err != nil {
			return err
		}
	} else {
		input, err := io.ReadAll(io.LimitReader(os.Stdin, (48<<20)+1))
		if err != nil || len(input) > 48<<20 {
			return d.ErrDenied
		}
		if mode == "replica" {
			if d.Digest(input) != expected || json.Unmarshal(input, &index) != nil {
				return d.ErrConflict
			}
		} else if len(input) > 16<<20 || json.Unmarshal(input, &checkpoints) != nil {
			return d.ErrDenied
		}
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
	var h d.Head
	var fingerprint string
	switch mode {
	case "import":
		raw, err := json.Marshal(index)
		if err != nil {
			return err
		}
		if err = stage(raw); err != nil {
			return err
		}
		fingerprint = d.Digest(raw)
	case "replica":
		h, err = w.RestoreReplica(ctx, index, c.ReplicaTarget, anchor, stage)
	case "backup":
		if tmp == nil {
			return d.ErrDenied
		}
		fingerprint, err = w.Backup(ctx, checkpoints, anchor, tmp)
	default:
		h, err = w.Restore(ctx, checkpoints, anchor, stage)
	}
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
	if fingerprint != "" {
		return json.NewEncoder(os.Stdout).Encode(struct{ Digest string }{fingerprint})
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		High, Prefix uint64
		Missing      int
	}{h.High, h.Prefix, len(h.Gaps)})
}
