// Package paashttp owns the separate private observation and mutation channels.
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

type Observer struct{ transport }
type Writer struct{ transport }

type transport struct {
	client                       *http.Client
	endpoint, installation, peer string
}

var errUnverified = errors.New("no verified deployment observation")

func NewObserver(dir, installation string) (*Observer, error) {
	if paas.ValidateID("installation", installation) != nil {
		return nil, errUnverified
	}
	client, peer := paas.DeliveryProbeIdentities(installation)
	t, err := newTransport(dir, installation, client, peer, paas.DeliveryProbePath)
	if err != nil {
		return nil, err
	}
	return &Observer{t}, nil
}

func NewWriter(dir, installation string) (*Writer, error) {
	if paas.ValidateID("installation", installation) != nil {
		return nil, errUnverified
	}
	client, peer := paas.DeliveryEffectIdentities(installation)
	t, err := newTransport(dir, installation, client, peer, paas.DeliveryEffectPath)
	if err != nil {
		return nil, err
	}
	return &Writer{t}, nil
}

func newTransport(dir, installation, client, peer, path string) (transport, error) {
	addr, security, err := processmtls.ServiceClient(dir, client, peer)
	if err != nil {
		return transport{}, err
	}
	roundTrip := &http.Transport{TLSClientConfig: security, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096}
	return transport{endpoint: "https://" + addr + path, installation: installation, peer: peer, client: &http.Client{
		Transport: roundTrip, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Observer) Probe(ctx context.Context, q paas.DeliveryProbe) (paas.DeliveryProof, error) {
	var none, v paas.DeliveryProof
	if c == nil || q.InstallationID != c.installation || !q.Valid(time.Now()) {
		return none, errUnverified
	}
	code, err := c.post(ctx, q, q.Until, &v)
	if err != nil || code != http.StatusOK || !q.Accepts(v, time.Now()) {
		return none, errUnverified
	}
	return v, nil
}

// A negative result means that the exact intent was absent in an
// authenticated read-only transaction. Transport failures never mean that.
func (c *Writer) Deliver(ctx context.Context, q paas.DeliveryEffect) (paas.DeliveryReceipt, bool, error) {
	var v, none paas.DeliveryReceipt
	if c == nil || q.Probe.InstallationID != c.installation || !q.Valid(time.Now()) {
		return none, false, errUnverified
	}
	code, err := c.post(ctx, q, q.Probe.Until, &v)
	if err == nil && code == http.StatusNotFound && q.Mode == "LOOKUP" && q.Valid(time.Now()) && v == (paas.DeliveryReceipt{RequestDigest: q.Digest()}) {
		return v, false, nil
	}
	if err != nil || code != http.StatusOK || !q.Accepts(v, time.Now()) {
		return none, false, errUnverified
	}
	return v, true, nil
}
func (c transport) post(ctx context.Context, q any, until time.Time, v any) (int, error) {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	raw, err := json.Marshal(q)
	if err != nil {
		return 0, errUnverified
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, errUnverified
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(r)
	if err != nil {
		return 0, errUnverified
	}
	defer res.Body.Close()
	if len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" ||
		contractjson.DecodeObject(res.Body, 4096, v) != nil || ctx.Err() != nil ||
		!processmtls.ServicePeer(res.TLS, c.peer, x509.ExtKeyUsageServerAuth, time.Now()) {
		return 0, errUnverified
	}
	return res.StatusCode, nil
}
