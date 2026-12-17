package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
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
	Projection *elk.Config `json:"projection,omitempty"`
	ID         string      `json:"id"`
	DSN        string      `json:"dsn"`
	Plan       domain.Plan `json:"plan"`
	Sources    []struct {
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
	rebuild := len(args) == 3 && args[0] == "rebuild"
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
	} else if (len(args) != 0 && !rebuild) || env("PROVISION_DSN_FILE") != "" {
		return domain.Denied
	}

	ledgers := map[string]postgres.Ledger{}
	var registrations []nethttp.Registration
	var deliveries []usecase.Delivery
	endpoints := map[string]bool{}
	keys := map[string]bool{}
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
		var projection *elk.Projection
		if c := ws.Projection; c != nil {
			if endpoints[c.Input] || endpoints[c.Search] || keys[c.Ingest.Password] || keys[c.Verify.Password] {
				return domain.Invalid
			}
			projection, err = elk.New(*c)
			if err != nil {
				return err
			}
			defer projection.Close()
			endpoints[c.Input], endpoints[c.Search] = true, true
			keys[c.Ingest.Password], keys[c.Verify.Password] = true, true
		}
		for _, src := range ws.Sources {
			if keys[src.Credential] {
				return domain.Invalid
			}
			keys[src.Credential] = true
			i := usecase.Intake{Store: l, Source: domain.Source{Space: ws.ID, ID: src.ID, Actions: src.Actions}, Now: time.Now}
			if projection != nil {
				deliveries = append(deliveries, usecase.Delivery{Store: l, Source: i.Source, Index: projection})
			}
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
	if rebuild {
		for _, d := range deliveries {
			if d.Source.Space == args[1] && d.Source.ID == args[2] {
				return ledgers[args[1]].Rebuild(ctx, args[2])
			}
		}
		return domain.Invalid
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
	}, func(ctx context.Context) error {
		var workers sync.WaitGroup
		for _, d := range deliveries {
			workers.Go(func() { d.Run(ctx) })
		}
		<-ctx.Done()
		workers.Wait()
		return nil
	})
}
