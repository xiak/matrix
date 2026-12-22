package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
	"github.com/xiak/matrix/app/service/tenancy/internal/data/postgres"
	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"github.com/xiak/matrix/app/service/tenancy/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "tenancy startup or execution failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	env := func(key string) string { return os.Getenv("MATRIX_TENANCY_" + key) }
	instance, audience := env("INSTANCE"), env("AUDIENCE")
	dsn, err := processconfig.ReadText(env("DATABASE_DSN_FILE"), 16384, true)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	var plan domain.Plan
	if path := env("PLAN_FILE"); path != "" {
		raw, err := processconfig.ReadFile(path, 4096, true)
		if err != nil || contractjson.DecodeObjectBytes(raw, 4096, &plan) != nil || !plan.Valid() {
			return domain.Invalid
		}
	}
	if len(args) == 1 && args[0] == "provision" {
		return postgres.Provision(ctx, pool, instance, audience, plan)
	}
	if len(args) > 0 {
		return errors.New("invalid command")
	}
	db := postgres.Database{Plan: plan, Pool: pool, Instance: instance, Audience: audience}
	if err = db.Check(ctx); err != nil {
		return err
	}
	hours, err := strconv.Atoi(env("RETENTION_HOURS"))
	if plan.Valid() && env("RETENTION_HOURS") == "" {
		hours, err = int(plan.RetentionHours), nil
	}
	if err != nil || hours < 1 || hours > 24*365*10 || plan.Valid() && int64(hours) != plan.RetentionHours {
		return errors.New("invalid retention period")
	}
	svc := usecase.Service{DB: db, Instance: instance, Audience: audience, Now: time.Now, Retention: time.Duration(hours) * time.Hour}
	var keys nethttp.Credentials
	raw, err := processconfig.ReadFile(env("CREDENTIALS_FILE"), 4096, true)
	if err != nil {
		return err
	}
	err = contractjson.DecodeObjectBytes(raw, 4096, &keys)
	clear(raw)
	if err != nil {
		return err
	}
	h, err := nethttp.New(svc, keys, db.Check)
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
	var bindings []notification.Binding
	if path := env("NOTIFICATIONS_FILE"); path != "" {
		raw, err := processconfig.ReadFile(path, 65536, true)
		if err != nil {
			return err
		}
		defer clear(raw)
		var cfg struct {
			Bindings []notification.Binding `json:"bindings"`
		}
		if contractjson.DecodeObjectBytes(raw, 65536, &cfg) != nil {
			return domain.Invalid
		}
		seen := map[string]bool{}
		for _, b := range cfg.Bindings {
			if !b.Valid() || seen[b.Subscription] || !domain.ValidID(b.Tenant) {
				return domain.Invalid
			}
			seen[b.Subscription] = true
		}
		bindings = cfg.Bindings
	}
	return processhttp.ServeTLSWithBackground(ctx, env("LISTEN_ADDRESS"), h, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
	}, func(ctx context.Context) error {
		for _, b := range bindings {
			go b.Run(ctx, db)
		}
		<-ctx.Done()
		return nil
	})
}
