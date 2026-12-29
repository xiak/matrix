package nethttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
)

func (v *handler) taskCatalog(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodGet, false) {
		return
	}
	resource, a, ok := v.taskProject(w, r)
	if !ok {
		return
	}
	result, err := mainline.OfficialTasks(resource, a)
	writeDelivery(w, r, result, err)
}

func (v *handler) taskProject(w http.ResponseWriter, r *http.Request) (devops.DevOpsProject, port.Authorization, bool) {
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return devops.DevOpsProject{}, port.Authorization{}, false
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if !ok {
		return devops.DevOpsProject{}, port.Authorization{}, false
	}
	resource, err := v.workflow.GetProject(r.Context(), pipelineconfiguration.GetProjectQuery{Authorization: a, ProjectID: project})
	if err != nil {
		writeWorkflowError(w, requestID(r), err)
		return devops.DevOpsProject{}, port.Authorization{}, false
	}
	return resource, a, true
}

func (v *handler) verificationPlan(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodPost, true) {
		return
	}
	graph, ok := decodeJSON[devops.VerificationGraph](w, r)
	if !ok {
		return
	}
	plan, err := devops.CompileVerificationGraph(graph)
	if len(r.Header.Values("Idempotency-Key")) != 0 || err != nil {
		writeProblem(w, requestID(r), http.StatusBadRequest, devops.ErrorInvalidArgument, "Invalid verification plan", "provide both mandatory checks, valid script instances and acyclic dependencies without a command key", false)
		return
	}
	project, a, ok := v.taskProject(w, r)
	if !ok {
		return
	}
	result, err := mainline.PreviewVerification(project, a, plan)
	writeDelivery(w, r, result, err)
}

func (v *handler) planCheck(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodPost, true) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	raw, ok := decodeJSON[json.RawMessage](w, r)
	if !ok {
		return
	}
	var input struct {
		Release   string               `json:"release"`
		OpensAt   string               `json:"opensAt"`
		ClosesAt  string               `json:"closesAt"`
		Tasks     []devops.TaskVersion `json:"tasks"`
		TeamTasks []domain.TeamTaskRef `json:"teamTasks,omitempty"`
	}
	if !exactProjectDocument(raw, &input) {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid plan check", "provide a release, window and selected task versions", false)
		return
	}
	opens, e1 := time.Parse(time.RFC3339, input.OpensAt)
	closes, e2 := time.Parse(time.RFC3339, input.ClosesAt)
	q := domain.PlanCheckRequest{Release: input.Release, OpensAt: opens, ClosesAt: closes, Tasks: input.Tasks, TeamTasks: input.TeamTasks}
	if e1 != nil || e2 != nil || opens.Format(time.RFC3339) != input.OpensAt || closes.Format(time.RFC3339) != input.ClosesAt ||
		len(r.Header.Values("Idempotency-Key")) != 0 || !q.Valid() {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid plan check", "provide a release, whole UTC seconds and distinct supported plan task versions without a command key", false)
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
	check := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, id)
	}
	result, err := v.config.Mainline.CheckPlan(r.Context(), project, a, q, check)
	if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}
