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

func (v *handler) releaseDuty(w http.ResponseWriter, r *http.Request) {
	v.serveReleaseLane(w, r, false)
}

func (v *handler) releaseBaseline(w http.ResponseWriter, r *http.Request) {
	v.serveReleaseLane(w, r, true)
}

func (v *handler) serveReleaseLane(w http.ResponseWriter, r *http.Request, baseline bool) {
	write := r.Method == http.MethodPost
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
		if baseline {
			writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid source baseline", "check the release, channel, revision and evidence", false)
			return
		}
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid release duty", "check the release, channel, revision and duty action", false)
	}
	var version uint64
	var lane domain.DutyKey
	var seal domain.SealCommand
	var command *domain.DutyCommand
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
		if baseline {
			var fields map[string]json.RawMessage
			if devops.Decode(bytes.NewReader(raw), &seal) != nil || !seal.Valid() || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || !bytes.HasPrefix(fields["jointReceiptDigest"], []byte(`"`)) {
				invalid()
				return
			}
		} else {
			var cmd domain.DutyCommand
			var fields map[string]json.RawMessage
			if devops.Decode(bytes.NewReader(raw), &cmd) != nil || !cmd.Valid() || json.Unmarshal(raw, &fields) != nil {
				invalid()
				return
			}
			size := 5
			if cmd.NeedsBasis() {
				size++
			}
			if cmd.Action == "REQUEST" {
				size++
				if string(fields["expiresAt"]) != `"`+cmd.ExpiresAt.Format("2006-01-02T15:04:05Z")+`"` {
					invalid()
					return
				}
			}
			if len(fields) != size {
				invalid()
				return
			}
			command = &cmd
		}
	} else {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || r.URL.ForceQuery || strings.Count(r.URL.RawQuery, "&")+1 != len(q) || len(r.Header.Values("Idempotency-Key")) != 0 {
			invalid()
			return
		}
		lane = domain.DutyKey{Project: project, Release: q.Get("release"), Channel: q.Get("channel")}
		if !domain.ValidRequirementRelease(lane.Release) || (lane.Channel != "NORMAL" && lane.Channel != "HOTFIX") {
			invalid()
			return
		}
		if q.Has("version") {
			version, err = strconv.ParseUint(q.Get("version"), 10, 64)
			if err != nil || version == 0 || version > devops.MaximumContractInteger || strconv.FormatUint(version, 10) != q.Get("version") || len(q) != 3 {
				invalid()
				return
			}
		} else if len(q) != 2 {
			invalid()
			return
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
	check := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, id)
	}
	var result any
	var err error
	lane.Scope.TenantID = a.TenantID
	switch {
	case baseline && write:
		result, err = v.config.Mainline.SealRelease(r.Context(), project, a, check, seal, key)
	case baseline:
		result, err = v.config.Mainline.ReleaseBaseline(r.Context(), lane, a, version, check)
	case command != nil:
		result, err = v.config.Mainline.DecideDuty(r.Context(), project, a, *command, key, check)
	default:
		result, err = v.config.Mainline.ReleaseDuty(r.Context(), r.Header.Get("Authorization"), lane, a, version, check)
	}
	switch {
	case errors.Is(err, domain.ErrInvalidRequirement):
		invalid()
	case baseline && errors.Is(err, domain.ErrRequirementMissing):
		writeProblem(w, requestID(r), 404, devops.ErrorNotFound, "Source baseline not found", "the requested revision was not found", false)
	case baseline && (errors.Is(err, domain.ErrRequirementConflict) || errors.Is(err, mainline.ErrStale)):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Baseline not sealed", "recheck the release, duty and original sources", false)
	case errors.Is(err, domain.ErrRequirementMissing):
		writeProblem(w, requestID(r), 404, devops.ErrorNotFound, "Duty decision not found", "the requested duty revision was not found", false)
	case errors.Is(err, domain.ErrRequirementConflict) || errors.Is(err, mainline.ErrStale):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Duty changed", "recheck the current duty and requirements", false)
	case errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated):
		writeAuthorizationError(w, requestID(r), err)
	default:
		writeDelivery(w, r, result, err)
	}
}
