// A provider-host process, separate from commerce HTTP, the read-only
// meter and product workloads. It never creates or removes resources.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx) != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "pool worker unavailable")
		os.Exit(1)
	}
}

func read(name string, dst any) error {
	raw, err := processconfig.ReadFile(os.Getenv("MATRIX_COMMERCE_"+name+"_FILE"), 1<<20, true)
	if err != nil {
		return err
	}
	defer clear(raw)
	return contractjson.DecodeObjectBytes(raw, 1<<20, dst)
}

func run(ctx context.Context) error {
	var p usecase.Policy
	var pins struct {
		Pool    string               `json:"pool"`
		Engines map[string]enginePin `json:"engines"`
	}
	if read("POLICY", &p) != nil || !p.Valid() || p.Workbench == nil || p.Workbench.ELK == nil ||
		read("STANDBY", &pins) != nil || !slices.Contains(p.Workbench.ELK.Elastic, pins.Pool) {
		return usecase.Denied
	}
	driver, err := bind(p, pins.Pool, pins.Engines)
	if err != nil {
		return err
	}
	driver.client = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer driver.client.CloseIdleConnections()
	dsn, err := processconfig.ReadText(os.Getenv("MATRIX_COMMERCE_DATABASE_DSN_FILE"), 16384, true)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	db, err := postgres.New(pool, p)
	if err != nil || db.Check(ctx) != nil {
		return usecase.Denied
	}
	for {
		attempt, cancel := context.WithTimeout(ctx, 35*time.Second)
		err := p.Reconcile(attempt, db, driver, pins.Pool, time.Now().UTC())
		cancel()
		if errors.Is(err, usecase.Denied) {
			return err
		}
		delay := 2 * time.Second
		if err != nil {
			fmt.Fprintln(os.Stderr, "pool reconciliation deferred")
			delay = 10 * time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}
