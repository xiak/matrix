package nethttp

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

const subscriptionsPath = "/v1/auth/notification-subscriptions"

func (value *handler) notificationSubscriptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	credential, ok := bearerCredential(w, r)
	if !ok {
		return
	}
	var cmd *iamv1.SetNotificationSubscriptionRequest
	if r.Pattern == subscriptionsPath {
		if !value.requireMethod(w, r, http.MethodGet) || !rejectQueryAndBody(w, r) {
			return
		}
	} else {
		if !value.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
			return
		}
		body, ok := decodeJSON[iamv1.SetNotificationSubscriptionRequest](value, w, r)
		if !ok {
			return
		}
		cmd = &body
	}
	center, err := value.workflow.NotificationSubscriptions(r.Context(), credential, r.PathValue("topic"), cmd)
	if err != nil {
		value.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, center)
}

// NotificationEventReceiver has no public gateway route and never accepts a
// login bearer or a forwarded identity. An ack reveals no recipient count.
type NotificationEventReceiver interface {
	AcceptNotificationEvent(context.Context, [32]byte, auditv1.ExchangeEvent) error
}

func NotificationEvents(receiver NotificationEventReceiver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.URL.EscapedPath() != iamv1.NotificationEventPath || r.URL.RawQuery != "" ||
			r.Header.Get("Origin") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		if now := time.Now(); now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var event auditv1.ExchangeEvent
		if r.Header.Get("Content-Type") != "application/cloudevents+json" || r.Header.Get("Content-Encoding") != "" ||
			iamv1.DecodeRequest(http.MaxBytesReader(w, r.Body, 4096), &event) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		err := receiver.AcceptNotificationEvent(r.Context(), sha256.Sum256(cert.Raw), event)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, identityaccess.ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, identityaccess.ErrInvalidArgument):
			w.WriteHeader(http.StatusUnprocessableEntity)
		case errors.Is(err, identityaccess.ErrForbidden):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
}
