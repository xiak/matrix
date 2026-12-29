package nethttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (v *handler) releaseReview(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodGet, false) {
		return
	}
	id, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	viewer, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	result, err := v.config.Mainline.ProjectReview(r.Context(), id, viewer, func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, viewer, action, kind, target)
	})
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	if err == nil && result.Flow != nil {
		result.Flow.Actors = v.config.Mainline.ReleaseActors(r.Context(), r.Header.Get("Authorization"), viewer, *result.Flow)
	}
	writeDelivery(w, r, result, err)
}

func (v *handler) releasePermissions(w http.ResponseWriter, r *http.Request) {
	method := http.MethodGet
	if r.Method == http.MethodPost {
		method = http.MethodPost
	}
	if !v.acceptEnvelope(w, r, method, method == http.MethodPost) {
		return
	}
	id, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	var key string
	var command mainline.EnforceReleasePermissions
	if method == http.MethodPost {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		command, ok = decodeJSON[mainline.EnforceReleasePermissions](w, r)
		if !ok {
			return
		}
	}
	viewer, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	authorize := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, viewer, action, kind, target)
	}
	var result any
	var err error
	if method == http.MethodPost {
		result, err = v.config.Mainline.EnforcePermissions(r.Context(), id, viewer, command, key, authorize)
	} else {
		result, err = v.config.Mainline.ReleasePermissions(r.Context(), id, viewer, authorize)
	}
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}

// time.Time accepts alternate offsets and silently truncates excess fractional
// digits. Verify the wire spelling before computing an idempotency digest.
// A null policy flag must never silently turn a planned graph into a free one.
func releaseDocument(raw []byte, cmd *domain.ReleaseCommand) bool {
	if devops.Decode(bytes.NewReader(raw), cmd) != nil || cmd.Validate() != nil {
		return false
	}
	var fields struct {
		Graph struct {
			Required json.RawMessage `json:"planRequired"`
		} `json:"graph"`
		Plan     json.RawMessage `json:"plan"`
		Template json.RawMessage `json:"template"`
	}
	if json.Unmarshal(raw, &fields) != nil || fields.Graph.Required != nil && string(fields.Graph.Required) != "true" {
		return false
	}
	if fields.Template != nil {
		return cmd.Template != nil && matchesProjectDocument(raw, cmd)
	}
	if cmd.Plan == nil {
		return fields.Plan == nil
	}
	var times struct{ OpensAt, ClosesAt string }
	return json.Unmarshal(fields.Plan, &times) == nil && times.OpensAt == cmd.Plan.OpensAt.Format(time.RFC3339) &&
		times.ClosesAt == cmd.Plan.ClosesAt.Format(time.RFC3339)
}

func (v *handler) releaseFlow(w http.ResponseWriter, r *http.Request) {
	method := http.MethodGet
	if r.Method == http.MethodPost {
		method = http.MethodPost
	}
	if !v.acceptEnvelope(w, r, method, method == http.MethodPost) {
		return
	}
	id, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	var key string
	var command *domain.ReleaseCommand
	if method == http.MethodPost {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		raw, ok := decodeJSON[json.RawMessage](w, r)
		if !ok {
			return
		}
		var body domain.ReleaseCommand
		if !releaseDocument(raw, &body) {
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
			return
		}
		command = &body
	}
	project, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	result, err := v.config.Mainline.Release(r.Context(), r.Header.Get("Authorization"), id, project, command, key, func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		var decision port.Authorization
		decision, ok = v.authorize(w, r, action, kind, target)
		if !ok {
			return decision, domain.ErrPublicationDenied
		}
		return decision, nil
	})
	if ok && (errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated)) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	if ok {
		if err == nil {
			result.Actors = v.config.Mainline.ReleaseActors(r.Context(), r.Header.Get("Authorization"), project, result)
		}
		writeDelivery(w, r, result, err)
	}
}
