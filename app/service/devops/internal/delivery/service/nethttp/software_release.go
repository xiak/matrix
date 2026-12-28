package nethttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (v *handler) softwareReleases(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	write := tag != "" && r.Method == http.MethodPost
	if write {
		if !v.acceptEnvelope(w, r, http.MethodPost, true) {
			return
		}
	} else if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	pipeline, ok := pathID(w, r, "pipelineId")
	if !ok {
		return
	}
	invalid := func() {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid software release", "check the tag, cursor, version and publication evidence", false)
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery || (tag != "" && !domain.ValidReleaseTag(tag)) ||
		(r.URL.RawQuery != "" && (tag != "" || strings.Contains(r.URL.RawQuery, "&") || q.Get("after") == "")) {
		invalid()
		return
	}
	var command *domain.SoftwareReleaseCommand
	var key string
	if write {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		raw, ok := decodeJSON[json.RawMessage](w, r)
		if !ok {
			return
		}
		var fields map[string]json.RawMessage
		var body domain.SoftwareReleaseCommand
		if devops.Decode(bytes.NewReader(raw), &body) != nil || body.Validate() != nil || json.Unmarshal(raw, &fields) != nil ||
			(body.Action == "SAVE" && len(fields) != 8) || (body.Action == "PUBLISH" && len(fields) != 3) {
			invalid()
			return
		}
		command = &body
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	check := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, target)
	}
	var result any
	if tag == "" {
		result, err = v.config.Mainline.SoftwareReleases(r.Context(), project, pipeline, a, q.Get("after"), check)
	} else {
		result, err = v.config.Mainline.SoftwareRelease(r.Context(), r.Header.Get("Authorization"), project, pipeline, tag, a, command, key, check)
	}
	switch {
	case errors.Is(err, domain.ErrInvalidSoftwareRelease):
		invalid()
	case errors.Is(err, domain.ErrSoftwareReleaseMissing):
		writeProblem(w, requestID(r), 404, devops.ErrorNotFound, "Software release not found", "the requested software release was not found", false)
	case errors.Is(err, domain.ErrSoftwareReleaseConflict), errors.Is(err, mainline.ErrStale):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Software release changed", "reload the release and verify the selected artifact", false)
	case errors.Is(err, port.ErrPermissionDenied), errors.Is(err, port.ErrUnauthenticated):
		writeAuthorizationError(w, requestID(r), err)
	default:
		writeDelivery(w, r, result, err)
	}
}
