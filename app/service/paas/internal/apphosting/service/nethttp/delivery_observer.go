package nethttp

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/processmtls"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
)

// Neither private endpoint is mounted on the public API. Even with a shared
// CA, the dedicated observer certificate cannot present a write request.
func deliveryEndpoint(client, path string, limit int64, run http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "close")
		if !processmtls.ServicePeer(r.TLS, client, x509.ExtKeyUsageClientAuth, time.Now()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.RequestURI != path || r.URL.Path != path ||
			r.ContentLength <= 0 || r.ContentLength > limit || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for h := range r.Header {
			switch http.CanonicalHeaderKey(h) {
			case "Content-Type", "Content-Length", "User-Agent", "Accept-Encoding", "Connection", "Accept":
			default:
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}

		run(w, r)
	})
}

func DeliveryObserverHandler(installation string, u *applicationlifecycle.Usecase, roles port.DeploymentRoleAuthority) http.Handler {
	client, _ := paas.DeliveryProbeIdentities(installation)
	return deliveryEndpoint(client, paas.DeliveryProbePath, 2048, func(w http.ResponseWriter, r *http.Request) {
		var q paas.DeliveryProbe
		if contractjson.DecodeObject(r.Body, 2048, &q) != nil || !q.Valid(time.Now()) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), q.Until)
		defer cancel()
		v, err := u.ProbeDelivery(ctx, roles, installation, q)
		if err != nil || ctx.Err() != nil || !q.Accepts(v, time.Now()) || !processmtls.ServicePeer(r.TLS, client, x509.ExtKeyUsageClientAuth, time.Now()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
}

func DeliveryEffectHandler(installation string, u *applicationlifecycle.Usecase, roles port.DeliveryWriter) http.Handler {
	client, _ := paas.DeliveryEffectIdentities(installation)
	return deliveryEndpoint(client, paas.DeliveryEffectPath, 4096, func(w http.ResponseWriter, r *http.Request) {
		var q paas.DeliveryEffect
		if contractjson.DecodeObject(r.Body, 4096, &q) != nil || !q.Valid(time.Now()) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), q.Probe.Until)
		defer cancel()
		v, err := u.Deliver(ctx, roles, installation, q)
		if !processmtls.ServicePeer(r.TLS, client, x509.ExtKeyUsageClientAuth, time.Now()) || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch {
		case q.Mode == "LOOKUP" && errors.Is(err, applicationlifecycle.ErrDeliveryAbsent):
			// Only this authenticated, challenge-bound negative receipt can
			// permit another attempt. A generic 404 is an unknown outcome.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(paas.DeliveryReceipt{RequestDigest: q.Digest()})
			return
		case errors.Is(err, port.ErrPermissionDenied), errors.Is(err, applicationlifecycle.ErrNotFound):
			w.WriteHeader(http.StatusForbidden)
			return
		case errors.Is(err, applicationlifecycle.ErrIdempotencyConflict), errors.Is(err, applicationlifecycle.ErrOperationInProgress), errors.Is(err, applicationlifecycle.ErrResourceVersionConflict):
			w.WriteHeader(http.StatusConflict)
			return
		case err != nil || !q.Accepts(v, time.Now()):
			// Unknown outcomes must be reconciled. No operation details leak.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
}
