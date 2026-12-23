// The site verifies agent observations locally. Only the receiver can append centrally.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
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
	local, p, err := sitefile.Open(source, "/state", key)
	clear(key)
	if err != nil {
		return err
	}
	defer local.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true}, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	root, err := os.OpenRoot("/source")
	if err != nil {
		return err
	}
	defer root.Close()
	binding, ingress, err := input()
	if err != nil {
		return err
	}
	c := workflow.Collector{Local: local, Evidence: sitefile.Proof{Root: root}, Input: binding, Source: source, Progress: p, Remote: sitefile.Uplink{Client: client}}
	var writer sync.Mutex
	wake := make(chan struct{}, 1)
	var closed bool
	handler := sitehttp.Logs(binding.Fingerprint, func(records []workflow.Record, digest string) error {
		writer.Lock()
		defer writer.Unlock()
		if closed {
			return workflow.ErrNotReady
		}
		err := c.Accept(records, digest)
		if c.NextContact.IsZero() {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		return err
	})
	server := &http.Server{Addr: ":4318", TLSConfig: ingress, Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 9 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServeTLS("", "") }()
	defer func() {
		_ = server.Close()
		writer.Lock()
		// Prevent queued handlers from accessing the journal after shutdown.
		closed = true
		writer.Unlock()
	}()

	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	last := ""
	wake <- struct{}{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-stopped:
			return err
		case <-tick.C:
		case <-wake:
		}
		writer.Lock()
		err = c.Tick(ctx, time.Now().UTC())
		state := c.Progress.Coverage
		writer.Unlock()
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

// Local installation controls both ends of this private connection. Agent
// certificates are not trusted by intake, nor are uplink keys mounted there.
func input() (workflow.InputBinding, *tls.Config, error) {
	var b workflow.InputBinding
	pin, err := os.ReadFile(secrets + "agent")
	if err != nil {
		return b, nil, err
	}
	epoch, fingerprint, ok := strings.Cut(strings.TrimSpace(string(pin)), " ")
	raw, decode := hex.DecodeString(fingerprint)
	b.Epoch, err = strconv.ParseUint(epoch, 10, 64)
	if !ok || decode != nil || len(raw) != 32 || err != nil || b.Epoch == 0 {
		return b, nil, site.ErrInvalid
	}
	b.Fingerprint = hex.EncodeToString(raw)
	cert, err := tls.LoadX509KeyPair(secrets+"ingress.pem", secrets+"ingress-key.pem")
	if err != nil {
		return b, nil, err
	}
	pem, err := os.ReadFile(secrets + "agent-ca.pem")
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return b, nil, site.ErrInvalid
	}
	return b, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true}, nil
}
