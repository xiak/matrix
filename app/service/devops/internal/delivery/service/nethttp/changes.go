package nethttp

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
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
		if len(values) != 1 || values[0] == "" || (name != "pipelineId" && name != "q" && name != "status" && name != "after") {
			invalid()
			return
		}
	}
	filter := mainline.ChangeFilter{Pipeline: devops.ResourceID(q.Get("pipelineId")), Status: devops.PipelineRunState(q.Get("status")), Query: q.Get("q"), After: q.Get("after")}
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
		detail, e := v.config.Mainline.Change(r.Context(), project, filter.Pipeline, run, a, pipeline, current)
		writeDelivery(w, r, detail, e)
		return
	}
	collection, ok := v.authorizeResource(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection", true)
	if !ok {
		return
	}
	page, e := v.config.Mainline.Changes(r.Context(), project, a, collection, filter, func(id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeMember(r, collection, id)
	})
	if errors.Is(e, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), e)
		return
	}
	writeDelivery(w, r, page, e)
}
