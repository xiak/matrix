package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "business audit startup or execution failed")
		os.Exit(1)
	}
}

type workspace struct {
	ID      string      `json:"id"`
	DSN     string      `json:"dsn"`
	Plan    domain.Plan `json:"plan"`
	Sources []struct {
		ID         string   `json:"id"`
		Credential string   `json:"credential"`
		Actions    []string `json:"actions"`
	} `json:"sources"`
}

func env(key string) string { return os.Getenv("MATRIX_BUSINESS_AUDIT_" + key) }

func run(ctx context.Context, args []string) error {
	var cfg struct {
		Workspaces []workspace `json:"workspaces"`
	}
	raw, err := processconfig.ReadFile(env("CONFIG_FILE"), 1<<20, true)
	if err != nil {
		return err
	}
	err = contractjson.DecodeObjectBytes(raw, 1<<20, &cfg)
	clear(raw)
	if err != nil || len(cfg.Workspaces) == 0 {
		return domain.Invalid
	}
	var setup *pgxpool.Pool
	if len(args) == 1 && args[0] == "provision" {
		dsn, err := processconfig.ReadText(env("PROVISION_DSN_FILE"), 16384, true)
		if err != nil {
			return err
		}
		setup, err = pgxpool.New(ctx, dsn)
		if err != nil {
			return err
		}
		defer setup.Close()
	} else if len(args) != 0 || env("PROVISION_DSN_FILE") != "" {
		return domain.Denied
	}

	ledgers := map[string]postgres.Ledger{}
	var registrations []nethttp.Registration
	for _, ws := range cfg.Workspaces {
		if _, ok := ledgers[ws.ID]; ok || !domain.ValidID(ws.ID) || !ws.Plan.Valid() || len(ws.Sources) == 0 || ws.DSN == "" {
			return domain.Invalid
		}
		pool, err := pgxpool.New(ctx, ws.DSN)
		if err != nil {
			return err
		}
		defer pool.Close()
		l := postgres.Ledger{Pool: pool, Space: ws.ID}
		ledgers[ws.ID] = l
		for _, src := range ws.Sources {
			i := usecase.Intake{Store: l, Source: domain.Source{Space: ws.ID, ID: src.ID, Actions: src.Actions}, Now: time.Now}
			registrations = append(registrations, nethttp.Registration{Credential: src.Credential, Intake: i})
		}
	}
	check := func(ctx context.Context) error {
		for _, ws := range cfg.Workspaces {
			if err := ledgers[ws.ID].Check(ctx, ws.Plan); err != nil {
				return err
			}
		}
		return nil
	}
	handler, err := nethttp.New(registrations, check)
	if err != nil {
		return err
	}
	if setup != nil {
		for _, ws := range cfg.Workspaces {
			login := ledgers[ws.ID].Pool.Config().ConnConfig.User
			if err := postgres.Provision(ctx, setup, ws.ID, login, ws.Plan); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(ctx); err != nil {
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
	return processhttp.ServeTLSWithBackground(ctx, env("LISTEN_ADDRESS"), handler, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
	}, func(ctx context.Context) error { <-ctx.Done(); return nil })
}
