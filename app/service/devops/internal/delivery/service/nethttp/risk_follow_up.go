package nethttp

import (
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

func (v *handler) riskFollowUp(w http.ResponseWriter, r *http.Request) {
	write := r.Method == http.MethodPost
	if write && !v.acceptEnvelopeMode(w, r, http.MethodPost, true, true) || !write && !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	version, e := strconv.ParseUint(q.Get("stepVersion"), 10, 64)
	s := mainline.RiskSelection{Project: project, Kind: q.Get("kind"), RunID: devops.ResourceID(q.Get("runId")), StepVersion: version, Digest: q.Get("evidenceDigest")}
	if err != nil || e != nil || q.Get("stepVersion") != strconv.FormatUint(version, 10) || strings.Count(r.URL.RawQuery, "&") != 5 || len(q) != 6 {
		writeDelivery(w, r, nil, domain.ErrInvalidRisk)
		return
	}
	for _, name := range []string{"kind", "runId", "stepVersion", "evidenceDigest"} {
		q.Del(name)
	}
	s.Window, ok = checkWindow(q.Encode())
	if !ok || !s.Valid() {
		writeDelivery(w, r, nil, domain.ErrInvalidRisk)
		return
	}
	var key string
	var cmd *domain.RiskCommand
	if write {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		c, decoded := decodeJSON[domain.RiskCommand](w, r)
		if !decoded {
			return
		}
		if !c.Valid() {
			writeDelivery(w, r, nil, domain.ErrInvalidRisk)
			return
		}
		cmd = &c
	}
	v.serveRisk(w, r, true, func(a, pipelines port.Authorization, authorize mainline.ProjectAuthorization) (any, error) {
		return v.config.Mainline.FollowRisk(r.Context(), a, pipelines, s, cmd, key, authorize)
	})
}

func (v *handler) riskRegister(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	window, ok := checkWindow(r.URL.RawQuery)
	if !ok || window.PipelineID != "" {
		writeDelivery(w, r, nil, domain.ErrInvalidRisk)
		return
	}
	v.serveRisk(w, r, true, func(a, pipelines port.Authorization, authorize mainline.ProjectAuthorization) (any, error) {
		return v.config.Mainline.RiskRegister(r.Context(), a, pipelines, project, window, authorize)
	})
}

type readRisk struct {
	ID string `json:"reminderId"`
}

func (v *handler) riskInbox(w http.ResponseWriter, r *http.Request) {
	write := r.Method == http.MethodPost
	if write && !v.acceptEnvelopeMode(w, r, http.MethodPost, true, true) || !write && !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	window, ok := checkWindow(r.URL.RawQuery)
	if !ok || window.PipelineID != "" {
		writeDelivery(w, r, nil, domain.ErrInvalidRisk)
		return
	}
	var id string
	if write {
		key, ok := idempotencyKey(w, r)
		if !ok {
			return
		}
		item, ok := decodeJSON[readRisk](w, r)
		if !ok {
			return
		}
		if key != item.ID || devops.ValidateDigest("reminderId", item.ID) != nil {
			writeDelivery(w, r, nil, domain.ErrInvalidRisk)
			return
		}
		id = item.ID
	}
	v.serveRisk(w, r, true, func(a, pipelines port.Authorization, authorize mainline.ProjectAuthorization) (any, error) {
		return v.config.Mainline.RiskInbox(r.Context(), a, pipelines, project, window, id, authorize)
	})
}

func (v *handler) riskSubscriptions(w http.ResponseWriter, r *http.Request) {
	write := r.Method == http.MethodPost
	if write && !v.acceptEnvelope(w, r, http.MethodPost, true) || !write && !v.acceptEnvelope(w, r, http.MethodGet, false) {
		return
	}
	var key string
	var cmd *domain.RiskSubscriptionChange
	if write {
		var ok bool
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		c, ok := decodeJSON[domain.RiskSubscriptionChange](w, r)
		if !ok {
			return
		}
		if !c.Valid() {
			writeDelivery(w, r, nil, domain.ErrInvalidRisk)
			return
		}
		cmd = &c
	}
	v.serveRisk(w, r, cmd != nil && cmd.Subscribe != nil, func(a, pipelines port.Authorization, authorize mainline.ProjectAuthorization) (any, error) {
		return v.config.Mainline.RiskSubscriptions(r.Context(), a, pipelines, cmd, key, authorize)
	})
}

func (v *handler) serveRisk(w http.ResponseWriter, r *http.Request, needPipelines bool, run func(port.Authorization, port.Authorization, mainline.ProjectAuthorization) (any, error)) {
	a, ok := v.authorizeResource(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, "collection", true)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	var pipelines port.Authorization
	if needPipelines {
		var err error
		pipelines, err = v.authorizeRelatedResource(r, a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
		if err != nil {
			writeAuthorizationError(w, requestID(r), err)
			return
		}
	}
	report, err := run(a, pipelines, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action == iam.ActionDevOpsRiskRead {
			for _, read := range []port.Authorization{pipelines, a} {
				if _, e := v.authorizeRelatedResource(r, a, read.Action, read.Resource.Kind, "collection", true); e != nil {
					return port.Authorization{}, e
				}
			}
		}
		return v.authorizeRelated(r, a, action, kind, id)
	})
	if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, report, err)
}
