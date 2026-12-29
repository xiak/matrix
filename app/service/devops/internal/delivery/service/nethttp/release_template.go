package nethttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strconv"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func templateDocument(raw []byte, cmd *domain.SaveTemplate) bool {
	if devops.Decode(bytes.NewReader(raw), cmd) != nil || !cmd.Valid() {
		return false
	}
	return exactGraphCommand(raw, cmd)
}

func exactGraphCommand(raw []byte, cmd any) bool {
	// This bounded graph is later copied into a release command. Omitted
	// coordinates, nulls and explicit empty optional fields must not quietly
	// become a different graph. Object member order is immaterial.
	encoded, err := json.Marshal(cmd)
	var submitted, normalized any
	return err == nil && json.Unmarshal(raw, &submitted) == nil &&
		json.Unmarshal(encoded, &normalized) == nil && reflect.DeepEqual(submitted, normalized)
}

func (v *handler) releaseTemplates(w http.ResponseWriter, r *http.Request) {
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
	var id devops.ResourceID
	var version uint64
	var cmd domain.SaveTemplate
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
		if !templateDocument(raw, &cmd) {
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
			return
		}
	} else if raw := r.URL.RawQuery; raw != "" || r.URL.ForceQuery {
		q, err := url.ParseQuery(raw)
		id = devops.ResourceID(q.Get("templateId"))
		n, e := strconv.ParseUint(q.Get("version"), 10, 64)
		if err != nil || e != nil || len(q) != 2 || len(q["templateId"]) != 1 || len(q["version"]) != 1 ||
			!domain.ValidTemplateID(id) || n == 0 || n > devops.MaximumContractInteger || strconv.FormatUint(n, 10) != q.Get("version") {
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
			return
		}
		version = n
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
	var err error
	var result any
	if write {
		result, err = v.config.Mainline.SaveTemplate(r.Context(), project, a, cmd, key, check)
	} else {
		var rows []domain.ReleaseTemplate
		rows, err = v.config.Mainline.ReleaseTemplates(r.Context(), project, a, id, version, check)
		if err == nil && id != "" {
			result = rows[0]
		} else if err == nil {
			summaries := make([]domain.ReleaseTemplateSummary, 0, len(rows))
			for _, row := range rows {
				summaries = append(summaries, row.ReleaseTemplateSummary)
			}
			result = struct {
				Scope   devops.ResourceScope            `json:"scope"`
				Project devops.ResourceID               `json:"projectId"`
				Items   []domain.ReleaseTemplateSummary `json:"items"`
			}{devops.ResourceScope{TenantID: a.TenantID}, project, summaries}
		}
	}
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}
