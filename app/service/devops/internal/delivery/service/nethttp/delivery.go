package nethttp

import (
	"encoding/json"
	"errors"
	"net/http"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (v *handler) delivery(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodGet, false) {
		return
	}
	id, ok := pathID(w, r, "pipelineId")
	if !ok {
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	state, err := v.config.Mainline.Read(r.Context(), a, id)
	writeDelivery(w, r, state, err)
}

func (v *handler) activateDelivery(w http.ResponseWriter, r *http.Request) {
	mutateDelivery(v, w, r, func(a port.Authorization, id devops.ResourceID, e domain.Enrollment) (any, error) {
		return e, v.config.Mainline.Activate(r.Context(), a, id, e)
	})
}
func (v *handler) transition(w http.ResponseWriter, r *http.Request) {
	mutateDelivery(v, w, r, func(a port.Authorization, id devops.ResourceID, s domain.SignedTransition) (any, error) {
		return v.config.Mainline.Report(r.Context(), a, id, s)
	})
}

func mutateDelivery[T any](v *handler, w http.ResponseWriter, r *http.Request, apply func(port.Authorization, devops.ResourceID, T) (any, error)) {
	if !v.acceptEnvelope(w, r, http.MethodPost, true) {
		return
	}
	id, ok := pathID(w, r, "pipelineId")
	if !ok {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	body, ok := decodeJSON[T](w, r)
	if !ok {
		return
	}
	raw, err := json.Marshal(body)
	if err != nil || domain.ContentDigest(raw) != key {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid request digest", "Idempotency-Key must identify the canonical command", false)
		return
	}
	result, err := apply(a, id, body)
	writeDelivery(w, r, result, err)
}

func writeDelivery(w http.ResponseWriter, r *http.Request, result any, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, result)
	case errors.Is(err, domain.ErrPublicationDenied):
		writeProblem(w, requestID(r), 403, devops.ErrorForbidden, "Delivery denied", "the requested delivery is not authorized", false)
	case errors.Is(err, mainline.ErrStale):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Delivery changed", "reload the delivery and verify the active revision", false)
	default:
		writeProblem(w, requestID(r), 503, devops.ErrorUnavailable, "Delivery unavailable", "the delivery workflow is unavailable", true)
	}
}
