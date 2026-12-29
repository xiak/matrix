package nethttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func (v *handler) teamTasks(w http.ResponseWriter, r *http.Request) {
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
	var key, id string
	var revision uint64
	var cmd domain.TeamTaskCommand
	if write {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		raw, ok := decodeJSON[json.RawMessage](w, r)
		if !ok {
			return
		}
		if !exactProjectDocument(raw, &cmd) || !cmd.Valid() {
			writeDelivery(w, r, nil, domain.ErrInvalidTeamTask)
			return
		}
	} else if r.URL.RawQuery != "" || r.URL.ForceQuery {
		q, err := url.ParseQuery(r.URL.RawQuery)
		id = q.Get("id")
		n, e := strconv.ParseUint(q.Get("revision"), 10, 64)
		if err != nil || e != nil || len(q) != 2 || len(q["id"]) != 1 || len(q["revision"]) != 1 || !domain.ValidTeamTaskID(id) || n == 0 || n > devops.MaximumContractInteger || strconv.FormatUint(n, 10) != q.Get("revision") {
			writeDelivery(w, r, nil, domain.ErrInvalidTeamTask)
			return
		}
		revision = n
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	if write {
		check := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
			return v.authorizeRelated(r, a, action, kind, id)
		}
		result, err := v.config.Mainline.DecideTeamTask(r.Context(), project, a, cmd, key, check)
		if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
			writeAuthorizationError(w, requestID(r), err)
			return
		}
		writeDelivery(w, r, result, err)
		return
	}
	rows, err := v.config.Mainline.TeamTasks(r.Context(), project, a, id, revision)
	if err != nil {
		writeDelivery(w, r, nil, err)
		return
	}
	if id != "" {
		writeDelivery(w, r, rows[0], nil)
		return
	}
	writeJSON(w, 200, struct {
		Scope   devops.ResourceScope `json:"scope"`
		Project devops.ResourceID    `json:"projectId"`
		Items   []domain.TeamTask    `json:"items"`
	}{devops.ResourceScope{TenantID: a.TenantID}, project, rows})
}
