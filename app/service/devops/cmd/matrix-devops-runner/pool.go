package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnersandboxdocker"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnerworkspacefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runnerexecution"
)

// A dedicated slot still initiates all connections. Its client certificate
// is issued by runner enrollment. It receives no secrets from the publisher.
type poolWorker struct {
	reportPresence bool
	nextPresence   time.Time
	instance       string
	origin         string
	client         *http.Client
	root           string
	engine         *runnersandboxdocker.Client
	verify         func(context.Context) (runnerexecution.Result, error)
	lastProbe      time.Time
}

var errSlot = errors.New("pool slot unavailable")

func newPoolWorker(c configuration, cert tls.Certificate, engine *runnersandboxdocker.Client, verify func(context.Context) (runnerexecution.Result, error)) (*poolWorker, error) {
	origin := os.Getenv("MATRIX_DEVOPS_RUNNER_POOL_ORIGIN")
	gateway, err := url.Parse(c.gatewayOrigin)
	if err != nil || net.ParseIP(gateway.Hostname()) == nil || origin != "https://"+net.JoinHostPort(gateway.Hostname(), "18448") {
		return nil, errSlot
	}
	ca, err := os.ReadFile(filepath.Join(c.credentialDirectory, "pool-ca.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errSlot
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}},
		MaxResponseHeaderBytes: 4096, DisableCompression: true, MaxIdleConns: 2, IdleConnTimeout: 10 * time.Second}
	root := filepath.Join(c.storageRoot, "builds")
	if err = os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errSlot
	}
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, errSlot
	}
	client := &http.Client{Transport: transport, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	observe, enabled := os.LookupEnv("MATRIX_DEVOPS_RUNNER_REPORT_PRESENCE")
	if enabled && observe != "1" {
		return nil, errSlot
	}
	return &poolWorker{reportPresence: enabled, instance: os.Getenv("MATRIX_DEVOPS_RUNNER_MACHINE_ID"), origin: origin, client: client, root: root, engine: engine, verify: verify}, nil
}
func (p *poolWorker) send(ctx context.Context, path, ticket string, body []byte) (*http.Response, error) {
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, p.origin+"/v1/pool/"+path, bytes.NewReader(body))
	if e != nil {
		return nil, errSlot
	}
	if p.instance != "" {
		r.Header.Set("X-Matrix-Instance", p.instance)
	}
	if ticket != "" {
		r.Header.Set("X-Matrix-Ticket", ticket)
	}
	return p.client.Do(r)
}
func (p *poolWorker) report(ctx context.Context, path, ticket string, body []byte) bool {
	resp, e := p.send(ctx, path, ticket, body)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

// A missed heartbeat cancels the sandbox. The dispatcher independently
// expires the ticket, including if the process or the entire host disappears.
func (p *poolWorker) keep(ctx context.Context, ticket string, stop context.CancelFunc) {
	timer := time.NewTicker(3 * time.Second)
	defer timer.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			renew, end := context.WithTimeout(ctx, 4*time.Second)
			ok := p.report(renew, "renew", ticket, nil)
			end()
			if ok {
				last = time.Now()
			} else if time.Since(last) > 12*time.Second {
				stop()
				return
			}
		}
	}
}

// A transport signal is independent of readiness. Never poll for work or
// extend a ticket on this path. Explicit rejections stop the optional signal.
func (p *poolWorker) signalPresence(ctx context.Context) {
	if !p.reportPresence || time.Now().Before(p.nextPresence) {
		return
	}
	p.nextPresence = time.Now().Add(8 * time.Second)
	brief, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := p.send(brief, "presence", "", nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != 429 {
		p.reportPresence = false
	}
}

func (p *poolWorker) once(ctx context.Context) (runnerexecution.Result, error) {
	var idle runnerexecution.Result
	if time.Since(p.lastProbe) > time.Minute {
		probe, stop := context.WithTimeout(ctx, 20*time.Second)
		status, err := p.engine.Preflight(probe)
		stop()
		if err != nil || !status.Eligible {
			p.signalPresence(ctx)
			return idle, errSlot
		}
		p.lastProbe = time.Now()
	}
	resp, err := p.send(ctx, "poll", "", nil)
	if err != nil {
		return idle, errSlot
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return idle, nil
	}
	ticket := resp.Header.Get("X-Matrix-Ticket")
	if resp.StatusCode != http.StatusOK || len(ticket) < 20 || len(ticket) > 128 {
		return idle, errSlot
	}
	task, cancel := context.WithTimeout(ctx, time.Duration(devopsv1.FixedRunTimeoutSeconds)*time.Second)
	defer cancel()
	go p.keep(task, ticket, cancel)
	data, err := io.ReadAll(io.LimitReader(resp.Body, devopsv1.MaximumSourceArchiveBytes+1))
	defer clear(data)
	if err != nil || int64(len(data)) > devopsv1.MaximumSourceArchiveBytes {
		return idle, errSlot
	}
	pkg := resp.Header.Get("X-Matrix-Package")
	digest := resp.Header.Get("X-Matrix-Source")
	if len(data) == 0 {
		if digest != "" || pkg != "" {
			return idle, errSlot
		}
		result, err := p.verify(task)
		p.report(task, "complete", ticket, nil)
		return result, err
	}
	hash := sha256.Sum256(data)
	if digest != "sha256:"+hex.EncodeToString(hash[:]) || !devopsv1.ValidMainPackage(pkg) {
		return idle, errSlot
	}
	binary, err := runnerworkspacefile.BuildSnapshot(task, p.root, data, func(ctx context.Context, effect, root string) ([]byte, error) {
		return p.engine.BuildMainline(ctx, effect, root, pkg)
	})
	defer clear(binary)
	if err != nil {
		binary = nil
	}
	if task.Err() == nil && !p.report(task, "complete", ticket, binary) {
		return idle, errSlot
	}
	return idle, nil
}
