// Package paashttp owns the private, read-only hosting channel.
// Neither a route nor the payload can supply a URL or a bearer credential.
package paashttp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/processmtls"
)

type Observer struct {
	client                       *http.Client
	endpoint, installation, peer string
}

var errUnverified = errors.New("no verified deployment observation")

func NewObserver(dir, installation string) (*Observer, error) {
	if paas.ValidateID("installation", installation) != nil {
		return nil, errUnverified
	}
	client, peer := paas.DeliveryProbeIdentities(installation)
	addr, security, err := processmtls.ServiceClient(dir, client, peer)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{TLSClientConfig: security, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096}
	return &Observer{endpoint: "https://" + addr + paas.DeliveryProbePath, installation: installation, peer: peer, client: &http.Client{
		Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Observer) Probe(ctx context.Context, q paas.DeliveryProbe) (paas.DeliveryProof, error) {
	var none, v paas.DeliveryProof
	if c == nil || q.InstallationID != c.installation || !q.Valid(time.Now()) {
		return none, errUnverified
	}
	ctx, cancel := context.WithDeadline(ctx, q.Until)
	defer cancel()
	raw, err := json.Marshal(q)
	if err != nil {
		return none, errUnverified
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return none, errUnverified
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(r)
	if err != nil {
		return none, errUnverified
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" ||
		contractjson.DecodeObject(res.Body, 4096, &v) != nil || ctx.Err() != nil || !q.Accepts(v, time.Now()) ||
		!processmtls.ServicePeer(res.TLS, c.peer, x509.ExtKeyUsageServerAuth, time.Now()) {
		return none, errUnverified
	}
	return v, nil
}
