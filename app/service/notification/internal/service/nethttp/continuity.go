package nethttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
)

func Protected(next http.Handler, c *usecase.Continuity, meter, operator func(string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/v1/site", "/v1/site/failback":
			auth := r.Header.Values("Authorization")
			if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || r.URL.RawQuery != "" || r.URL.ForceQuery {
				w.WriteHeader(403)
				return
			}
			key := auth[0][7:]
			ctx, stop := context.WithTimeout(r.Context(), 2*time.Second)
			defer stop()
			if r.URL.Path == "/v1/site" && r.Method == "GET" && meter(key) {
				s, e := c.Inspect(ctx)
				if e != nil {
					w.WriteHeader(503)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(s)
				return
			}
			if r.URL.Path == "/v1/site/failback" && r.Method == "POST" && operator(key) {
				var request struct {
					Epoch uint64 `json:"epoch"`
				}
				if r.Header.Get("Content-Type") != "application/json" || contractjson.DecodeObject(r.Body, 128, &request) != nil || request.Epoch == 0 {
					w.WriteHeader(400)
					return
				}
				switch c.Failback(ctx, request.Epoch) {
				case nil:
					w.WriteHeader(204)
				case domain.Conflict:
					w.WriteHeader(409)
				default:
					w.WriteHeader(503)
				}
				return
			}
			w.WriteHeader(403)
			return
		}
		if c.Term() == 0 {
			w.WriteHeader(503)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// The independent edge can be replicated behind the same service DNS.
// It has no Redis or channel credentials. Retry only reads and the
// immutable message submission. Never repeat an operator or replay call.
func Ingress(sites []string) (http.Handler, error) {
	if len(sites) != 2 || sites[0] == sites[1] {
		return nil, domain.Invalid
	}
	for _, s := range sites {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || s != "https://"+u.Host {
			return nil, domain.Invalid
		}
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, MaxIdleConnsPerHost: 128, IdleConnTimeout: 45 * time.Second, DisableCompression: true}
	client := http.Client{Transport: tr, Timeout: 2800 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var preferred atomic.Uint32
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		path := r.URL.Path
		get := r.Method == "GET"
		submit := r.Method == "POST" && path == "/v1/messages"
		receipt := strings.TrimPrefix(path, "/v1/messages/")
		replay := r.Method == "POST" && strings.HasSuffix(receipt, "/replay") && domain.ValidKey(strings.TrimSuffix(receipt, "/replay"))
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || !(submit || replay || get && (path == "/ready" || path == "/v1/messages" || domain.ValidKey(receipt) || path == "/inbox" || path == "/inbox.js" || path == "/inbox.css")) {
			w.WriteHeader(404)
			return
		}
		payload, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if e != nil || !submit && len(payload) != 0 {
			w.WriteHeader(400)
			return
		}
		start := preferred.Load()
		for attempt := uint32(0); attempt < 2; attempt++ {
			index := (start + attempt) % 2
			ctx := r.Context()
			if ctx.Err() != nil {
				return
			}
			req, err := http.NewRequestWithContext(ctx, r.Method, sites[index]+path, bytes.NewReader(payload))
			if err != nil {
				w.WriteHeader(400)
				return
			}
			for _, h := range []string{"Content-Type", "Authorization", "X-Matrix-Subscription", "X-Matrix-Tenant"} {
				for _, v := range r.Header.Values(h) {
					req.Header.Add(h, v)
				}
			}
			res, e := client.Do(req)
			if e == nil {
				body, readErr := io.ReadAll(io.LimitReader(res.Body, (128<<10)+1))
				res.Body.Close()
				if res.StatusCode < 500 && (res.StatusCode < 300 || res.StatusCode >= 400) && readErr == nil && len(body) <= 128<<10 {
					preferred.Store(index)
					for _, h := range []string{"Content-Type", "Content-Security-Policy", "Referrer-Policy", "X-Content-Type-Options"} {
						if v := res.Header.Get(h); v != "" {
							w.Header().Set(h, v)
						}
					}
					w.WriteHeader(res.StatusCode)
					_, _ = w.Write(body)
					return
				}
			}
			if replay {
				break
			}
		}
		w.WriteHeader(503)
	}), nil
}
