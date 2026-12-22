package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Only the installation provisions addresses, trust anchors and slot
// identities. A console user can select a subset, never a network target.
type nodeListener struct {
	HostDirectory string `json:"hostDirectory,omitempty"`
	Address       string `json:"address"`
	Namespace     string `json:"namespace"`
	Nodes         []struct {
		Name     string `json:"name"`
		Identity string `json:"identity"`
	} `json:"nodes"`
}

func (o operator) listenWorkers(env environment) (*mainline.Fleet, func(), error) {
	config := env.Workers
	var roster []domain.PoolNode
	invalid := func() (*mainline.Fleet, func(), error) { return nil, nil, domain.ErrPublicationDenied }
	if config == nil || len(config.Nodes) == 0 || len(config.Nodes) > devops.MaxPoolNodes || config.Namespace == "" {
		return invalid()
	}
	names := map[string]bool{}
	for _, n := range config.Nodes {
		id, err := executorgatewayhttp.RunnerID(n.Identity)
		if err != nil || !strings.HasPrefix(id, devops.PoolRunnerPrefix(env.Scope.TenantID)) ||
			!strings.HasPrefix(n.Identity, config.Namespace+"/nodes/") || !strings.HasSuffix(n.Identity, "/slots/1") ||
			devops.ValidateID("node", n.Name) != nil || names[n.Name] || names[id] {
			return invalid()
		}
		names[n.Name] = true
		names[id] = true
		node := domain.PoolNode{ID: id, Name: n.Name}
		if config.HostDirectory != "" {
			node.Power = "COLD"
		}
		roster = append(roster, node)
	}
	crt, e := o.read("pool-server.crt")
	key, k := o.read("pool-server.key")
	defer clear(key)
	ca, c := o.read("pool-runner-ca.pem")
	roots := x509.NewCertPool()
	cert, err := tls.X509KeyPair(crt, key)
	if e != nil || k != nil || c != nil || err != nil || !roots.AppendCertsFromPEM(ca) {
		return invalid()
	}
	configTLS, err := executorgatewayhttp.NewRunnerTLSConfig(cert, roots, config.Namespace)
	if err != nil {
		return invalid()
	}
	listener, err := net.Listen("tcp", config.Address)
	if err != nil {
		return invalid()
	}
	f := mainline.NewFleet(roster)
	s := &http.Server{Handler: workerReceiver{f}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 4096}
	go func() { _ = s.Serve(tls.NewListener(listener, configTLS)) }()
	return f, func() { _ = s.Close() }, nil
}

type workerReceiver struct{ fleet *mainline.Fleet }

func (h workerReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		len(r.TLS.PeerCertificates[0].URIs) != 1 || r.ContentLength < 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id, err := executorgatewayhttp.RunnerID(r.TLS.PeerCertificates[0].URIs[0].String())
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/v1/pool/poll":
		job, err := h.fleet.PollMachine(id, r.Header.Get("X-Matrix-Instance"))
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if job.Ticket == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("X-Matrix-Ticket", job.Ticket)
		w.Header().Set("X-Matrix-Package", job.Package)
		w.Header().Set("Content-Type", "application/octet-stream")
		if len(job.Snapshot) > 0 {
			fmt.Fprintln(os.Stderr, "dispatch", id, domain.ContentDigest(job.Snapshot))
			w.Header().Set("X-Matrix-Source", domain.ContentDigest(job.Snapshot))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(job.Snapshot)
		clear(job.Snapshot)
	case "/v1/pool/renew", "/v1/pool/complete":
		done := r.URL.Path == "/v1/pool/complete"
		ticket := r.Header.Get("X-Matrix-Ticket")
		if (!done && r.ContentLength != 0) || r.ContentLength > 32<<20 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err = h.fleet.Touch(id, ticket, false, nil); err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if done {
			b, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
			if readErr != nil || int64(len(b)) != r.ContentLength || h.fleet.Touch(id, ticket, true, b) != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
