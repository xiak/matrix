package executorgatewayhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

const NodeReportPath = "/v1/pool/node-observation"

// Probe destinations are provisioned with the service, never derived from a
// tenant request. No admin operation or worker assignment is exposed here.
type NodeProbes struct{ routes map[string]*AdminClient }

func (p *NodeProbes) Register(workload, origin string, certificate tls.Certificate, roots *x509.CertPool) error {
	u, err := url.Parse(origin)
	invalid := errors.New("invalid pool observation route")
	if err != nil || u == nil || !strings.HasPrefix(workload, "pool-") || devops.ValidateDigest("workload", "sha256:"+strings.TrimPrefix(workload, "pool-")) != nil || p.routes[workload] != nil {
		return invalid
	}
	host := net.ParseIP(u.Hostname())
	if host == nil || (!host.IsPrivate() && !host.IsLoopback()) {
		return invalid
	}
	client, err := NewAdminClient(origin, u.Hostname(), certificate, roots)
	if err != nil {
		return invalid
	}
	if p.routes == nil {
		p.routes = make(map[string]*AdminClient)
	}
	p.routes[workload] = client
	return nil
}

func (p *NodeProbes) ProbeNodes(ctx context.Context, q domain.NodeChallenge) (domain.NodeReport, bool, error) {
	var empty domain.NodeReport
	client := p.routes[q.Workload]
	if client == nil {
		return empty, false, nil
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return empty, true, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.origin+NodeReportPath, bytes.NewReader(raw))
	if err != nil {
		return empty, true, err
	}
	req.Header.Set("Content-Type", "application/json")
	// Always perform a fresh mutual handshake, including after a rotation.
	req.Close = true
	res, err := client.httpClient.Do(req)
	if err != nil {
		return empty, true, domain.ErrPublicationDenied
	}
	defer res.Body.Close()
	var report domain.NodeReport
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength < 1 || res.ContentLength > 1024 || devops.Decode(res.Body, &report) != nil {
		return empty, true, domain.ErrPublicationDenied
	}
	return report, true, nil
}
