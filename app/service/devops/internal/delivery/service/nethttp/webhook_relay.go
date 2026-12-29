package nethttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceingress"
)

// The relay has no credentials, no host port and no API other than a single
// signed event sink on the provider's private network. Preserve the bytes
// signed by the provider. Only source-ingress authenticates and admits the event.
func NewWebhookRelay(tenant devops.TenantID, connection, adapter devops.ResourceID) (http.Handler, error) {
	route := sourcev1.RelayPath(adapter)
	if route == "" || devops.ValidateResourceScope(devops.ResourceScope{TenantID: tenant}) != nil ||
		devops.ValidateID("sourceConnectionId", string(connection)) != nil {
		return nil, errors.New("invalid webhook binding")
	}
	client := &http.Client{
		Timeout:       4 * time.Second,
		Transport:     &http.Transport{MaxConnsPerHost: 4, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &webhookRelay{adapter: adapter, route: route, target: "http://devops-api:8080/v1/source-ingress/" + string(tenant) + "/" + string(connection),
		client: client, slots: make(chan struct{}, 4)}, nil
}

type webhookRelay struct {
	adapter devops.ResourceID
	route   string
	target  string
	client  *http.Client
	slots   chan struct{}
}

func (relay *webhookRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.RequestURI() != relay.route || r.URL.IsAbs() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	select {
	case relay.slots <- struct{}{}:
		defer func() { <-relay.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	for _, key := range forbiddenSourceIngressHeaders {
		if len(r.Header.Values(key)) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	headers := http.Header{"Content-Type": {"application/json"}}
	fields := sourcev1.ReadWebhookHeaders(r.Header)[relay.adapter]
	if len(fields) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for key, value := range fields {
		if len(value) > 128 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		headers.Set(key, value)
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sourceingress.MaximumWebhookBodyBytes))
	defer clear(raw)
	if err != nil || len(raw) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// An identical delivery id, signature and body are safe to replay after
	// an unavailable ingress. Do not replay a rejection or a redirect.
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	status := http.StatusServiceUnavailable
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
		out, err := http.NewRequestWithContext(ctx, http.MethodPost, relay.target, bytes.NewReader(raw))
		if err != nil {
			break
		}
		out.Header = headers.Clone()
		res, err := relay.client.Do(out)
		if err != nil {
			status = http.StatusServiceUnavailable
			continue
		}
		res.Body.Close()
		status = res.StatusCode
		if status != http.StatusBadGateway && status != http.StatusServiceUnavailable && status != http.StatusGatewayTimeout {
			break
		}
	}
	if status != http.StatusNoContent {
		log.Printf("webhook response %d", status)
		if status < 400 || status >= 500 && status != http.StatusServiceUnavailable {
			status = http.StatusBadGateway
		}
	}
	w.WriteHeader(status)
}
