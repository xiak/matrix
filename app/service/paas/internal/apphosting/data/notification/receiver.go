// Package notification translates the closed PaaS fact vocabulary into
// the platform's service-to-service notification contract.
package notification

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/publishnotification"
)

type Receiver struct {
	client   *http.Client
	endpoint string
}

func New(origin string, trust, certificate, key []byte) (*Receiver, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || origin != "https://"+u.Host {
		return nil, errors.New("invalid notification origin")
	}
	roots := x509.NewCertPool()
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil || !roots.AppendCertsFromPEM(trust) {
		return nil, errors.New("invalid notification identity")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
	}, IdleConnTimeout: time.Minute, MaxResponseHeaderBytes: 8192}
	return &Receiver{client: &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		endpoint: origin + iamv1.NotificationEventPath}, nil
}

func (r *Receiver) Send(ctx context.Context, tenant string, e publishnotification.Event) publishnotification.Outcome {
	event, err := iamv1.NewNotificationEvent(iamv1.AccountID(tenant), "paas", e.Deployment, "paas-"+e.ID, iamv1.NotificationFact(e.Fact), e.Occurred)
	if err != nil {
		return publishnotification.Rejected
	}
	body, err := json.Marshal(event)
	if err != nil {
		return publishnotification.Rejected
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return publishnotification.Rejected
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	resp, err := r.client.Do(req)
	if err != nil {
		return publishnotification.Retry
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return publishnotification.Delivered
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return publishnotification.Retry
	}
	if resp.StatusCode >= 500 {
		return publishnotification.Retry
	}
	return publishnotification.Rejected
}
