package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/commerce/internal/data/iam"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "commerce startup or execution failed")
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string) error {
	env := func(k string) string { return os.Getenv("MATRIX_COMMERCE_" + k) }
	if len(args) == 1 && args[0] == "migration-cost" {
		read := func(key string, dst any) error {
			raw, err := processconfig.ReadFile(env(key), 1<<20, true)
			if err != nil {
				return err
			}
			defer clear(raw)
			return contractjson.DecodeObjectBytes(raw, 1<<20, dst)
		}
		var terms usecase.MigrationTerms
		if err := read("MIGRATION_FILE", &terms); err != nil {
			return err
		}
		var receipt *usecase.MigrationReceipt
		if env("RECEIPT_FILE") != "" {
			receipt = new(usecase.MigrationReceipt)
			if err := read("RECEIPT_FILE", receipt); err != nil {
				return err
			}
		}
		bill, err := terms.Account(receipt)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(bill)
	}
	if len(args) == 1 && args[0] == "meter-tokens" {
		return meterTokens(ctx, env("SAMPLE_FILE"), env("RECEIPT_FILE"))
	}
	if len(args) == 1 && args[0] == "sample-postgres" {
		raw, err := processconfig.ReadFile(env("SAMPLE_FILE"), 16384, true)
		if err != nil {
			return err
		}
		var input postgres.Sample
		if err := contractjson.DecodeObjectBytes(raw, 16384, &input); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		observation, err := input.Read(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(observation)
	}
	content, err := processconfig.ReadFile(env("POLICY_FILE"), 1<<20, true)
	if err != nil {
		return err
	}
	var policy usecase.Policy
	if err = contractjson.DecodeObjectBytes(content, 1<<20, &policy); err != nil {
		return err
	}
	dsn, err := processconfig.ReadText(env("DATABASE_DSN_FILE"), 16384, true)
	if err != nil {
		return err
	}
	var db postgres.Database
	if file := env("WRITERS_FILE"); file != "" {
		raw, e := processconfig.ReadFile(file, 16384, true)
		if e != nil {
			return e
		}
		var cfg postgres.WriterTopology
		if e = contractjson.DecodeObjectBytes(raw, 16384, &cfg); e != nil {
			return e
		}
		writers, e := postgres.OpenWriters(ctx, dsn, cfg)
		if e != nil {
			return e
		}
		defer writers.Close()
		db, err = writers.Bind(policy)
	} else {
		pool, e := pgxpool.New(ctx, dsn)
		if e != nil {
			return e
		}
		defer pool.Close()
		db, err = postgres.New(pool, policy)
	}
	if err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "provision" {
		return db.Provision(ctx)
	}
	if len(args) != 0 {
		return errors.New("unknown commerce command")
	}
	if err = db.Check(ctx); err != nil {
		return err
	}
	authority, err := iam.New(env("IAM_ENDPOINT"))
	if err != nil {
		return err
	}
	key, err := processconfig.ReadFile(env("TLS_KEY_FILE"), 32768, true)
	if err != nil {
		return err
	}
	defer clear(key)
	cert, err := processconfig.ReadFile(env("TLS_CERT_FILE"), 65536, false)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return err
	}
	h := nethttp.New(usecase.Service{Policy: policy, DB: db, Now: time.Now}, authority.Identity, db.Check)
	return processhttp.ServeTLSWithBackground(ctx, env("LISTEN_ADDRESS"), h, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}, func(ctx context.Context) error { <-ctx.Done(); return nil })
}
