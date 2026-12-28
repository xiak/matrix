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

const MergeObservationPath = "/v1/pool/merge-observation"

type sourceKey struct {
	tenant     devops.TenantID
	connection devops.ResourceID
}

// Each tenant/connection has one installation-selected route. Never pick
// whichever pool responds first when the installation is ambiguous.
type IntegrationRoutes struct {
	pools   *PoolRoutes
	sources map[sourceKey]string
}

func (p *PoolRoutes) IntegrationRoutes(pools []domain.PoolWorkload) (*IntegrationRoutes, error) {
	r := &IntegrationRoutes{pools: p, sources: make(map[sourceKey]string)}
	for _, w := range pools {
		key := sourceKey{w.Tenant, w.Connection}
		id, err := w.ID()
		if err != nil || !p.Configured(id) || r.sources[key] != "" {
			return nil, domain.ErrPublicationDenied
		}
		r.sources[key] = id
	}
	return r, nil
}

type MergeQuery struct {
	Workload string            `json:"workloadId"`
	Probe    domain.MergeProbe `json:"probe"`
}

func (r *IntegrationRoutes) ObserveMerge(ctx context.Context, q domain.MergeProbe) (domain.MergeObservation, error) {
	var out domain.MergeObservation
	id := r.sources[sourceKey{q.Scope.TenantID, q.Binding.SourceConnectionID}]
	if id == "" {
		return out, domain.ErrPublicationDenied
	}
	err := r.pools.request(ctx, id, MergeObservationPath, 1024, MergeQuery{Workload: id, Probe: q}, &out)
	return out, err
}

const NodeReportPath = "/v1/pool/node-observation"

// Probe destinations are provisioned with the service, never derived from a
// tenant request. No admin operation or worker assignment is exposed here.
type PoolRoutes struct{ routes map[string]*AdminClient }

func (p *PoolRoutes) Register(workload, origin string, certificate tls.Certificate, roots *x509.CertPool) error {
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

func (p *PoolRoutes) Configured(workload string) bool { return p != nil && p.routes[workload] != nil }

func (p *PoolRoutes) ProbeNodes(ctx context.Context, q domain.NodeChallenge) (domain.NodeReport, bool, error) {
	var report domain.NodeReport
	if !p.Configured(q.Workload) {
		return report, false, nil
	}
	err := p.request(ctx, q.Workload, NodeReportPath, 1024, q, &report)
	return report, true, err
}

const VerificationWindowPath = "/v1/pool/mr-window"

func (p *PoolRoutes) ScheduleVerification(ctx context.Context, v domain.VerificationWindow) error {
	if !p.Configured(v.Workload) {
		return domain.ErrPublicationDenied
	}
	var ack struct {
		Renewal string `json:"renewalDigest"`
	}
	if err := p.request(ctx, v.Workload, VerificationWindowPath, 256, v, &ack); err != nil || ack.Renewal != v.Renewal {
		return domain.ErrPublicationDenied
	}
	return nil
}

const HeartbeatPath = "/v1/pool/capacity-renewal"

const RouteHostingPath = "/v1/pool/mainline-hosting-signature"

func (p *PoolRoutes) SignHosting(ctx context.Context, q domain.HostingSignature) (domain.SignedTransition, error) {
	var result domain.SignedTransition
	if !p.Configured(q.Challenge.PoolID) {
		return result, domain.ErrPublicationDenied
	}
	err := p.request(ctx, q.Challenge.PoolID, RouteHostingPath, 8192, q, &result)
	return result, err
}

const RoutePublicationPath = "/v1/pool/mainline-publication"
const PublicationReceiptLimit = 256 << 10

func (p *PoolRoutes) ExchangePublication(ctx context.Context, q domain.PublicationRequest) (domain.SignedTransition, error) {
	var result domain.SignedTransition
	if !p.Configured(q.Challenge.PoolID) {
		return result, domain.ErrPublicationDenied
	}
	err := p.request(ctx, q.Challenge.PoolID, RoutePublicationPath, PublicationReceiptLimit, q, &result)
	return result, err
}

const RouteBuildPath = "/v1/pool/mainline-build"

func (p *PoolRoutes) ExchangeBuild(ctx context.Context, q domain.BuildRequest) (domain.BuildReply, error) {
	var result domain.BuildReply
	if !p.Configured(q.Challenge.PoolID) {
		return result, domain.ErrPublicationDenied
	}
	err := p.request(ctx, q.Challenge.PoolID, RouteBuildPath, 4096, q, &result)
	return result, err
}

const RouteHeartbeatPath = "/v1/pool/delivery-readiness"

// This channel only reaches the installation configured for the pool.
// The route does not supply an address, certificate or process identity.
func (p *PoolRoutes) AttestRoute(ctx context.Context, q domain.RouteChallenge) (domain.RouteAttestation, error) {
	var answer domain.RouteAttestation
	if !p.Configured(q.PoolID) {
		return answer, domain.ErrPublicationDenied
	}
	err := p.request(ctx, q.PoolID, RouteHeartbeatPath, 2048, q, &answer)
	return answer, err
}

func (p *PoolRoutes) Attest(ctx context.Context, q domain.HeartbeatChallenge) (domain.CapacityRenewal, error) {
	var report domain.CapacityRenewal
	if !p.Configured(q.Workload) {
		return report, domain.ErrPublicationDenied
	}
	err := p.request(ctx, q.Workload, HeartbeatPath, 8192, q, &report)
	return report, err
}

func (p *PoolRoutes) request(ctx context.Context, workload, path string, limit int64, q, report any) error {
	client := p.routes[workload]
	raw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.origin+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// Always perform a fresh mutual handshake, including after a rotation.
	req.Close = true
	res, err := client.httpClient.Do(req)
	if err != nil {
		return domain.ErrPublicationDenied
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength < 1 || res.ContentLength > limit || devops.Decode(res.Body, report) != nil {
		return domain.ErrPublicationDenied
	}
	return nil
}
