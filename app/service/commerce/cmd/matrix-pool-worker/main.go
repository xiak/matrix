// A provider-host process, separate from commerce HTTP, the read-only
// meter and product workloads. It never creates or removes resources.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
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

type relocation struct {
	Terms       *usecase.MigrationTerms `json:"terms,omitempty"`
	Reservation string                  `json:"reservation"`
	Target      string                  `json:"target"`
	Config      string                  `json:"config"`
	Directory   string                  `json:"directory"`
	DSNFile     string                  `json:"dsnFile"`
}

// Only the sibling product binary can authorize a route. No customer
// input selects executable, credentials, endpoints or command arguments.
func (r relocation) project(ctx context.Context, move usecase.Transfer) (bool, error) {
	path, err := os.Executable()
	if err != nil {
		return false, err
	}
	if !filepath.IsAbs(r.Config) || !filepath.IsAbs(r.Directory) || !filepath.IsAbs(r.DSNFile) {
		return false, usecase.Denied
	}
	program := filepath.Join(filepath.Dir(path), "matrix-business-audit"+filepath.Ext(path))
	cmd := exec.CommandContext(ctx, program, "relocate")
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + r.Config, "MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + r.Directory, "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE=" + r.DSNFile}
	b, err := json.Marshal(move)
	if err != nil {
		return false, err
	}
	cmd.Stdin = bytes.NewReader(b)
	out, err := cmd.Output()
	if err != nil {
		return false, err
	}
	switch string(out) {
	case "committed\n":
		return true, nil
	case "aborted\n":
		return false, nil
	default:
		return false, usecase.Denied
	}
}

func run(ctx context.Context) error {
	var p usecase.Policy
	var pins struct {
		Relocation *relocation          `json:"relocation,omitempty"`
		Pool       string               `json:"pool"`
		Engines    map[string]enginePin `json:"engines"`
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
		if r := pins.Relocation; err == nil && r != nil {
			err = p.Consolidate(attempt, db, pins.Pool, r.Target, r.Reservation, time.Now().UTC(), r.project, r.Terms)
		}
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
