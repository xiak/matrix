package nethttp

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/processmtls"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
)

// This handler is never mounted on the public API or its browser gateway.
// Subject credentials, forwarded identity and idempotent commands have no
// place on a point-in-time service probe.
func DeliveryObserverHandler(installation string, u *applicationlifecycle.Usecase, roles port.DeploymentRoleAuthority) http.Handler {
	client, _ := paas.DeliveryProbeIdentities(installation)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "close")
		if !processmtls.ServicePeer(r.TLS, client, x509.ExtKeyUsageClientAuth, time.Now()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.RequestURI != paas.DeliveryProbePath || r.URL.Path != paas.DeliveryProbePath ||
			r.ContentLength <= 0 || r.ContentLength > 2048 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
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
