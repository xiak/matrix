// matrix-site runs exactly one of two principals. The edge reader has a
// read-only log mount and no database access. Only the receiver can append.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	db "github.com/xiak/matrix/app/service/audit/internal/data/site"
	"github.com/xiak/matrix/app/service/audit/internal/data/sitefile"
	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
	"github.com/xiak/matrix/app/service/audit/internal/service/sitehttp"
	workflow "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
)

const secrets = "/run/site/"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "Site process stopped. Check private inputs, journal integrity and file permissions.")
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cert, err := tls.LoadX509KeyPair(secrets+"cert.pem", secrets+"key.pem")
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(secrets + "ca.pem")
	ca := x509.NewCertPool()
	if err != nil || !ca.AppendCertsFromPEM(pem) || len(os.Args) != 2 {
		return site.ErrInvalid
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}
	switch os.Args[1] {
	case "receive":
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = ca
		return receive(ctx, cfg)
	case "collect":
		cfg.RootCAs = ca
		cfg.ServerName = "site-intake"
		return collect(ctx, cfg)
	default:
		return site.ErrInvalid
	}
}

func receive(ctx context.Context, cfg *tls.Config) error {
	dsn, err := os.ReadFile(secrets + "dsn")
	if err != nil {
		return err
	}
	pc, err := pgxpool.ParseConfig(strings.TrimSpace(string(dsn)))
	clear(dsn)
	if err != nil {
		return err
	}
	pc.MaxConns = 4
	pc.ConnConfig.ConnectTimeout = 2 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return err
	}
	defer pool.Close()
	server := http.Server{Addr: ":8443", TLSConfig: cfg, Handler: sitehttp.Handler(workflow.Receiver{Intake: db.Intake{Pool: pool}}),
		ReadTimeout: 4 * time.Second, WriteTimeout: 6 * time.Second, ReadHeaderTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { <-ctx.Done(); _ = server.Close() }()
	if err = server.ListenAndServeTLS("", ""); errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func collect(ctx context.Context, cfg *tls.Config) error {
	id, err := os.ReadFile(secrets + "source")
	if err != nil {
		return err
	}
	source := strings.TrimSpace(string(id))
	key, err := os.ReadFile(secrets + "journal-key")
	if err != nil {
		return err
	}
	local, p, err := sitefile.Open(source, "/source", "/state", key)
	clear(key)
	if err != nil {
		return err
	}
	defer local.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true}, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := workflow.Collector{Local: local, Source: source, Progress: p, Remote: sitefile.Uplink{Client: client}}
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			err = c.Tick(ctx, time.Now().UTC())
			state := c.Progress.Coverage
			switch {
			case errors.Is(err, site.ErrForbidden):
				state = "DENIED"
			case errors.Is(err, site.ErrGap):
				state = "GAP"
			case err != nil:
				state = "DEFERRED"
			}
			if last != state {
				fmt.Println("Site transfer", state)
				last = state
			}
		}
	}
}
