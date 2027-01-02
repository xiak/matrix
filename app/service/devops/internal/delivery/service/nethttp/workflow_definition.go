package nethttp

import (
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
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
)

func (v *handler) developmentTasks(w http.ResponseWriter, r *http.Request) {
	v.taskRequest(w, r, false)
}
func (v *handler) testRequests(w http.ResponseWriter, r *http.Request) {
	v.taskRequest(w, r, true)
}
func (v *handler) taskRequest(w http.ResponseWriter, r *http.Request, testing bool) {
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
	var checks []string
	var overview, review bool
	var cmd domain.DevelopmentCommand
	var test domain.TaskTestCommand
	if write {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		raw, ok := decodeJSON[json.RawMessage](w, r)
		if !ok {
			return
		}
		if testing && (!exactProjectDocument(raw, &test) || !test.Valid()) || !testing && (!exactProjectDocument(raw, &cmd) || !cmd.Valid()) {
			writeDelivery(w, r, nil, domain.ErrDevelopment)
			return
		}
	} else if r.URL.RawQuery != "" || r.URL.ForceQuery {
		q, err := url.ParseQuery(r.URL.RawQuery)
		id = q.Get("id")
		if err == nil && !testing && len(q) == 1 && len(q["view"]) == 1 && q.Get("view") == "overview" {
			overview = true
		} else if err == nil && !testing && len(q) == 1 && len(q["review"]) == 1 && domain.ValidDevelopmentID(q.Get("review")) {
			id, review = q.Get("review"), true
			w.Header().Set("Cache-Control", "private, no-store")
		} else if err == nil && !testing && len(q) == 1 && len(q["checks"]) == 1 {
			checks = strings.Split(q.Get("checks"), ",")
		} else if err != nil || len(q) != 1 || len(q["id"]) != 1 || !domain.ValidDevelopmentID(id) {
			writeDelivery(w, r, nil, domain.ErrDevelopment)
			return
		}
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	authorize := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, target)
	}
	var result any
	var err error
	if review {
		result, err = v.config.Development.Review(r.Context(), project, a, id, authorize)
	} else if overview {
		w.Header().Set("Cache-Control", "private, no-store")
		result, err = v.config.Development.Overview(r.Context(), project, a, authorize)
	} else if checks != nil {
		result, err = v.config.Development.WorkflowStates(r.Context(), project, a, checks, authorize)
	} else if testing && write {
		result, err = v.config.Development.Test(r.Context(), project, a, test, key, authorize)
	} else if testing {
		result, err = v.config.Development.Tests(r.Context(), project, a, id, authorize)
	} else if write && cmd.Planning() {
		result, err = v.config.Development.Plan(r.Context(), project, a, cmd, key, authorize)
	} else if write {
		result, err = v.config.Development.Change(r.Context(), project, a, cmd, key, authorize)
	} else {
		result, err = v.config.Development.Read(r.Context(), project, a, id, authorize)
	}
	if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	if err == nil && !write {
		names, _ := v.authorizer.(port.ProjectActors)
		credential := r.Header.Get("Authorization")
		switch view := result.(type) {
		case runadmission.TaskOverview:
			if view.Work != nil && len(view.Work.Items) > 0 {
				row := view.Work.Items[0]
				view.Work.GitLab = v.gitLabWeb(r, a, project, row.Binding, row.BindingDigest)
				view.Work.Actors = v.config.Development.WorkActors(r.Context(), names, credential, a, view)
			}
		case runadmission.DevelopmentPage:
			if len(view.Items) > 0 {
				row := view.Items[0]
				view.GitLab = v.gitLabWeb(r, a, project, row.Binding, row.BindingDigest)
			}
			view.Actors = v.config.Development.PageActors(r.Context(), names, credential, a, view)
			result = view
		}
	}
	writeDelivery(w, r, result, err)
}

func (v *handler) workflowInstances(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	var selection mainline.WorkflowSelection
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		q, err := url.ParseQuery(r.URL.RawQuery)
		switch {
		case err == nil && len(q) == 1 && len(q["id"]) == 1 && q.Get("id") != "":
			selection.Instance = q.Get("id")
		case err == nil && len(q) == 2 && len(q["workflowId"]) == 1 && q.Get("workflowId") != "" && len(q["revision"]) == 1:
			selection.Workflow = q.Get("workflowId")
			selection.Revision, err = strconv.ParseUint(q.Get("revision"), 10, 64)
			if err != nil || strconv.FormatUint(selection.Revision, 10) != q.Get("revision") {
				selection.Revision = 0
			}
		default:
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
			return
		}
		if !selection.Valid() {
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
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
	related := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, id)
	}
	result, err := v.config.Mainline.WorkflowHistory(r.Context(), project, a, selection, related)
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	response := struct {
		mainline.WorkflowHistory
		Task *runadmission.WorkflowTask `json:"task,omitempty"`
	}{WorkflowHistory: result}
	if err == nil && result.Playback != nil && len(result.Items) == 1 && result.Items[0].Binding != "" {
		item := result.Items[0]
		response.GitLab = v.gitLabWeb(r, a, project, item.Binding, item.BindingDigest)
		if hint := result.Playback.TaskCandidate; hint != "" && item.Origin == "MERGE_REQUEST" && selection.Instance == item.ID {
			response.Task = v.config.Development.TaskForInstance(r.Context(), project, a, item.ID, hint, item.Digest, item.Revision, related)
		}
	}
	writeDelivery(w, r, response, err)
}

func (v *handler) workflowDefinitions(w http.ResponseWriter, r *http.Request) {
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
	var key, id, compare string
	var revision uint64
	var cmd domain.WorkflowCommand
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
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
			return
		}
	} else if r.URL.RawQuery != "" || r.URL.ForceQuery {
		q, err := url.ParseQuery(r.URL.RawQuery)
		id = q.Get("id")
		fields := 2
		if q.Has("compare") {
			compare = q.Get("compare")
			if len(q["compare"]) != 1 || compare != "active" && compare != "previous" {
				writeDelivery(w, r, nil, domain.ErrInvalidFlow)
				return
			}
			fields++
		}
		n, e := strconv.ParseUint(q.Get("revision"), 10, 64)
		if err != nil || e != nil || len(q) != fields || len(q["id"]) != 1 || len(q["revision"]) != 1 || !domain.ValidWorkflowID(id) || n == 0 || n > devops.MaximumContractInteger || strconv.FormatUint(n, 10) != q.Get("revision") {
			writeDelivery(w, r, nil, domain.ErrInvalidFlow)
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
	authorize := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, target)
	}
	var result any
	var err error
	if write {
		result, err = v.config.Mainline.ReviseWorkflow(r.Context(), project, a, cmd, key, authorize)
	} else if compare != "" {
		w.Header().Set("Cache-Control", "private, no-store")
		result, err = v.config.Mainline.CompareWorkflow(r.Context(), project, a, id, revision, compare, authorize)
	} else {
		var rows []domain.WorkflowDefinition
		rows, err = v.config.Mainline.WorkflowDefinitions(r.Context(), project, a, id, revision, authorize)
		if err == nil && id != "" {
			result = rows[0]
		} else if err == nil {
			items := make([]domain.WorkflowSummary, len(rows))
			for i, row := range rows {
				items[i] = row.WorkflowSummary
			}
			result = struct {
				Scope   devops.ResourceScope     `json:"scope"`
				Project devops.ResourceID        `json:"projectId"`
				Items   []domain.WorkflowSummary `json:"items"`
			}{devops.ResourceScope{TenantID: a.TenantID}, project, items}
		}
	}
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}

func (v *handler) workflowNodeTypes(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodGet, false) {
		return
	}
	resource, a, ok := v.taskProject(w, r)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	authorize := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, target)
	}
	var catalog any
	var err error
	if r.PathValue("pipelineId") != "" {
		id, ok := pathID(w, r, "pipelineId")
		if !ok {
			return
		}
		catalog, err = v.config.Mainline.RecentInvocations(r.Context(), resource, a, id, authorize)
	} else {
		catalog, err = v.config.Mainline.WorkflowNodeTypes(r.Context(), resource, a, authorize)
	}
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, catalog, err)
}
