package nethttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (v *handler) requirements(w http.ResponseWriter, r *http.Request) {
	v.requirementQuery(w, r, false)
}

func (v *handler) integration(w http.ResponseWriter, r *http.Request) {
	v.requirementQuery(w, r, true)
}

func (v *handler) requirementQuery(w http.ResponseWriter, r *http.Request, integration bool) {
	id := r.PathValue("requirementId")
	write := (id != "" || integration) && r.Method == http.MethodPost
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
	invalid := func() {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid requirement", "check the requirement identifier, revision, references and decision", false)
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery || (r.URL.RawQuery != "" && strings.Count(r.URL.RawQuery, "&")+1 != len(q)) || id != "" && !domain.ValidRequirementID(id) {
		invalid()
		return
	}
	var version uint64
	for name, values := range q {
		if len(values) != 1 || values[0] == "" {
			invalid()
			return
		}
		if id == "" {
			if name != "after" && name != "release" && name != "pipelineId" && name != "runId" && !(integration && name == "reconcile") {
				invalid()
				return
			}
		} else {
			version, err = strconv.ParseUint(values[0], 10, 64)
			if name != "version" || err != nil || version == 0 || version > devops.MaximumContractInteger || strconv.FormatUint(version, 10) != values[0] {
				invalid()
				return
			}
		}
	}
	wholeRelease := integration && id == ""
	reconcile := q.Get("reconcile")
	fields := 1
	if reconcile != "" {
		if devops.ValidateDigest("reconcile", reconcile) != nil {
			invalid()
			return
		}
		fields++
	}
	if wholeRelease && !write && (len(q) != fields || !domain.ValidRequirementRelease(q.Get("release")) || len(r.Header.Values("Idempotency-Key")) != 0) ||
		integration && !wholeRelease && !write && version == 0 {
		invalid()
		return
	}
	var command *domain.RequirementCommand
	var joint domain.JointCommand
	var decision domain.IntegrationCommand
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
		if wholeRelease {
			if len(q) != 0 || devops.Decode(bytes.NewReader(raw), &joint) != nil || !joint.Valid() {
				invalid()
				return
			}
		} else if integration {
			if devops.Decode(bytes.NewReader(raw), &decision) != nil || !decision.Valid() {
				invalid()
				return
			}
		} else {
			// SAVE and decisions are closed, disjoint commands. Reject even
			// zero-valued fields from the other command (including null).
			var body domain.RequirementCommand
			var fields map[string]json.RawMessage
			if devops.Decode(bytes.NewReader(raw), &body) != nil || body.Validate() != nil ||
				json.Unmarshal(raw, &fields) != nil ||
				(body.Action == "SAVE" && len(fields) != 9) || (body.Action != "SAVE" && len(fields) != 3) {
				invalid()
				return
			}
			command = &body
		}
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
	if wholeRelease && write {
		result, err = v.config.Mainline.StartJointCheck(r.Context(), project, a, check, joint, key)
	} else if wholeRelease && reconcile != "" {
		result, err = v.config.Mainline.ReconcileRelease(r.Context(), project, q.Get("release"), reconcile, a, check)
	} else if wholeRelease {
		result, err = v.config.Mainline.ReleaseIntegration(r.Context(), project, q.Get("release"), a, check)
	} else if id == "" {
		filter := mainline.RequirementFilter{Release: q.Get("release"), Pipeline: devops.ResourceID(q.Get("pipelineId")), Run: devops.ResourceID(q.Get("runId")), After: q.Get("after")}
		result, err = v.config.Mainline.Requirements(r.Context(), project, a, filter, check)
	} else if integration && write {
		result, err = v.config.Mainline.DecideIntegration(r.Context(), project, id, a, check, decision, key)
	} else if integration {
		result, err = v.config.Mainline.Integration(r.Context(), project, id, version, a, check)
	} else {
		result, err = v.config.Mainline.Requirement(r.Context(), r.Header.Get("Authorization"), project, id, version, a, command, key, check)
	}
	switch {
	case errors.Is(err, domain.ErrInvalidRequirement):
		invalid()
	case errors.Is(err, domain.ErrRequirementMissing):
		writeProblem(w, requestID(r), 404, devops.ErrorNotFound, "Requirement not found", "the requested requirement revision was not found", false)
	case errors.Is(err, domain.ErrRequirementConflict) || errors.Is(err, mainline.ErrStale):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Requirement changed", "reload the requirement and check its delivery evidence", false)
	case errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated):
		writeAuthorizationError(w, requestID(r), err)
	default:
		writeDelivery(w, r, result, err)
	}
}
