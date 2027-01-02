package nethttp

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
)

func (v *handler) changes(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	run := devops.ResourceID(r.PathValue("runId"))
	q, err := url.ParseQuery(r.URL.RawQuery)
	invalid := func() {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid argument", "check project change filters and cursor", false)
	}
	if err != nil || r.URL.ForceQuery || (r.URL.RawQuery != "" && strings.Count(r.URL.RawQuery, "&")+1 != len(q)) {
		invalid()
		return
	}
	for name, values := range q {
		if len(values) != 1 || values[0] == "" || (name != "pipelineId" && name != "repositoryBindingId" && name != "changeNumber" && name != "bindingDigest" && name != "q" && name != "status" && name != "after") {
			invalid()
			return
		}
	}
	filter := mainline.ChangeFilter{Binding: devops.ResourceID(q.Get("repositoryBindingId")), Pipeline: devops.ResourceID(q.Get("pipelineId")), Status: devops.PipelineRunState(q.Get("status")), Query: q.Get("q"), After: q.Get("after")}
	filter.BindingDigest = q.Get("bindingDigest")
	if raw := q.Get("changeNumber"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != raw {
			invalid()
			return
		}
		filter.Number = n
	}
	if !filter.Valid() || (run != "" && (devops.ValidatePipelineRunID("runId", run) != nil || len(q) != 1 || filter.Pipeline == "")) {
		invalid()
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	if run != "" {
		pipeline, ok := v.authorize(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, filter.Pipeline)
		if !ok {
			return
		}
		current, ok := v.authorize(w, r, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, run)
		if !ok {
			return
		}
		if strings.HasSuffix(r.Pattern, "/timing") {
			result, err := v.config.Mainline.ChangeTiming(r.Context(), project, filter.Pipeline, run, a, pipeline, current)
			writeDelivery(w, r, result, err)
			return
		}
		export := strings.HasSuffix(r.Pattern, "/sbom")
		if export || strings.HasSuffix(r.Pattern, "/supply-chain") {
			result, err := v.config.Mainline.SupplyChain(r.Context(), project, filter.Pipeline, run, a, pipeline, current)
			if err != nil {
				writeDelivery(w, r, nil, err)
				return
			}
			writeSupplyChain(w, r, result, export)
			return
		}
		related := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
			return v.authorizeRelated(r, a, action, kind, target)
		}
		original := strings.HasSuffix(r.Pattern, "/original")
		var detail mainline.ChangeDetail
		var e error
		if original {
			detail, e = v.config.Mainline.OriginalChange(r.Context(), project, filter.Pipeline, run, a, pipeline, current, related)
		} else {
			detail, e = v.config.Mainline.Change(r.Context(), project, filter.Pipeline, run, a, pipeline, current)
		}
		if errors.Is(e, port.ErrUnauthenticated) || errors.Is(e, port.ErrPermissionDenied) {
			writeAuthorizationError(w, requestID(r), e)
			return
		}
		if e != nil {
			writeDelivery(w, r, nil, e)
			return
		}
		detail.GitLab = v.gitLabWeb(r, a, project, detail.BindingID, detail.BindingDigest)
		response := struct {
			mainline.ChangeDetail
			Workflow *mainline.RunWorkflow `json:"workflow,omitempty"`
			Task     *runadmission.RunTask `json:"task,omitempty"`
		}{ChangeDetail: detail}
		if detail.Flow.ReplayOf == "" {
			if v.config.Development != nil {
				response.Task = v.config.Development.TaskForRun(r.Context(), project, a, detail.Flow.RunID, filter.Pipeline, detail.InputDigest, related)
			}
			parent := v.config.Mainline.WorkflowForRun(r.Context(), detail, a, related)
			if parent != nil && (response.Task == nil || response.Task.Instance == parent.Instance && response.Task.Node == parent.Node) {
				response.Workflow = parent
			}
		}
		if original || detail.Flow.ReplayOf == "" {
			// GitLab, task and workflow lookups may have outlived a read grant.
			for _, grant := range []port.Authorization{a, pipeline, current} {
				if _, e = related(grant.Action, grant.Resource.Kind, devops.ResourceID(grant.Resource.ID)); e != nil {
					writeAuthorizationError(w, requestID(r), e)
					return
				}
			}
			if original {
				if _, e = related(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, detail.Flow.RunID); e != nil {
					writeAuthorizationError(w, requestID(r), e)
					return
				}
			}
		}
		writeDelivery(w, r, response, nil)
		return
	}
	collection, ok := v.authorizeResource(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
	if !ok {
		return
	}
	// A pasted MR link may only identify a currently readable GitLab destination.
	// Recheck once the per-pipeline lookups finish, including on cursor errors.
	visible := func() bool {
		return filter.BindingDigest == "" || v.gitLabWeb(r, a, project, filter.Binding, filter.BindingDigest) != nil
	}
	if !visible() {
		writeDelivery(w, r, nil, domain.ErrPublicationDenied)
		return
	}
	page, e := v.config.Mainline.Changes(r.Context(), project, a, collection, filter, func(id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeMember(r, collection, id)
	})
	if errors.Is(e, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), e)
		return
	}
	if !visible() {
		writeDelivery(w, r, nil, domain.ErrPublicationDenied)
		return
	}
	writeDelivery(w, r, page, e)
}

func (v *handler) personalWork(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	after := q.Get("after")
	if err != nil || r.URL.ForceQuery || r.URL.RawQuery != "" && (strings.Contains(r.URL.RawQuery, "&") || devops.ValidateID("after", after) != nil) {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid project cursor", "use the previous page's nextAfter", false)
		return
	}
	a, ok := v.authorizeResource(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, "collection", true)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	var tasks mainline.TaskInbox
	if service := v.config.Development; service != nil {
		tasks = func(viewer port.Authorization, check mainline.ProjectAuthorization) ([]domain.PersonalTask, error) {
			return service.PersonalTasks(r.Context(), viewer, runadmission.TaskAuthorization(check))
		}
	}
	page, err := v.config.Mainline.PersonalWork(r.Context(), a, devops.ResourceID(after), func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, id)
	}, func() (port.Authorization, error) {
		return v.authorizeRelatedResource(r, a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
	}, tasks)
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	if err == nil {
		if _, err = v.authorizeRelatedResource(r, a, a.Action, a.Resource.Kind, "collection", true); err != nil {
			writeAuthorizationError(w, requestID(r), err)
			return
		}
	}
	writeDelivery(w, r, page, err)
}

func (v *handler) moduleUsage(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery || r.URL.RawQuery != "" && (strings.Contains(r.URL.RawQuery, "&") || !mainline.ValidPublicationID(q.Get("after"))) {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid publication cursor", "use only the previous page's nextAfter", false)
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	collection, ok := v.authorizeResource(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	page, err := v.config.Mainline.ModuleUsage(r.Context(), project, a, collection, q.Get("after"), func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, id)
	})
	if errors.Is(err, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	if err == nil {
		for _, previous := range []port.Authorization{a, collection} {
			current, ok := v.authorizeResource(w, r, previous.Action, previous.Resource.Kind, devops.ResourceID(previous.Resource.ID), previous.List)
			if !ok {
				return
			}
			if current.Subject != previous.Subject || current.TenantID != previous.TenantID {
				writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
				return
			}
		}
	}
	writeDelivery(w, r, page, err)
}

func (v *handler) checkHistory(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	q, parseErr := url.ParseQuery(r.URL.RawQuery)
	var projects []devops.ResourceID
	for _, id := range q["projectId"] {
		projects = append(projects, devops.ResourceID(id))
	}
	q.Del("projectId")
	window, valid := checkWindow(q.Encode())
	if parseErr != nil || strings.Count(r.URL.RawQuery, "&") != 1+len(projects) || !valid || window.PipelineID != "" || !mainline.ValidHistoryProjects(projects) {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid history window", "select one to eight distinct projectId values and a UTC from and until up to 31 days apart", false)
		return
	}
	a, ok := v.authorizeResource(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, "collection", true)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	pipelines, err := v.authorizeRelatedResource(r, a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
	if err != nil {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	report, err := v.config.Mainline.CheckHistory(r.Context(), a, pipelines, projects, window, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, id)
	})
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	if err == nil {
		for _, read := range []port.Authorization{pipelines, a} {
			if _, e := v.authorizeRelatedResource(r, a, read.Action, read.Resource.Kind, "collection", true); e != nil {
				writeAuthorizationError(w, requestID(r), e)
				return
			}
		}
	}
	writeDelivery(w, r, report, err)
}

func (v *handler) checkMetrics(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	window, ok := checkWindow(r.URL.RawQuery)
	if !ok {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid check window", "supply UTC from and until with whole seconds, at most 31 days apart, and an optional pipelineId", false)
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	collection, ok := v.authorizeResource(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	result, err := v.config.Mainline.CheckMetrics(r.Context(), project, a, collection, window, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, collection, action, kind, id)
	})
	if errors.Is(err, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}

func checkWindow(raw string) (domain.CheckWindow, bool) {
	q, err := url.ParseQuery(raw)
	if err != nil || strings.Count(raw, "&")+1 != len(q) {
		return domain.CheckWindow{}, false
	}
	for k, v := range q {
		if len(v) != 1 || v[0] == "" || (k != "from" && k != "until" && k != "pipelineId") {
			return domain.CheckWindow{}, false
		}
	}
	from, e1 := time.Parse(time.RFC3339, q.Get("from"))
	until, e2 := time.Parse(time.RFC3339, q.Get("until"))
	w := domain.CheckWindow{From: from, Until: until, PipelineID: devops.ResourceID(q.Get("pipelineId"))}
	return w, e1 == nil && e2 == nil && from.UTC().Format(time.RFC3339) == q.Get("from") && until.UTC().Format(time.RFC3339) == q.Get("until") && w.Valid()
}
