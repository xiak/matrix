// Package sitehttp terminates the site-only mTLS protocol. This handler is
// never installed on the browser or public product router.
package sitehttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
	control "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
)

func Handler(s control.Receiver) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/file:sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(403)
			return
		}
		// Do not let keep-alive extend certificate lifetime.
		for _, cert := range r.TLS.VerifiedChains[0] {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				w.WriteHeader(403)
				return
			}
		}
		peer := site.Hash(r.TLS.PeerCertificates[0].Raw)
		if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		var batch site.Transfer
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&batch) != nil || decoder.Decode(new(any)) != io.EOF {
			w.WriteHeader(400)
			return
		}
		ack, err := s.Accept(r.Context(), peer, batch)
		switch {
		case errors.Is(err, site.ErrForbidden):
			w.WriteHeader(403)
		case errors.Is(err, site.ErrInvalid):
			w.WriteHeader(400)
		case errors.Is(err, site.ErrConflict), errors.Is(err, site.ErrGap):
			w.WriteHeader(409)
		case err != nil:
			w.WriteHeader(503)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ack)
		}
	})
	return mux
}
