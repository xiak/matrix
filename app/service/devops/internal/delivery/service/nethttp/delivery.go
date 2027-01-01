package nethttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (v *handler) delivery(w http.ResponseWriter, r *http.Request) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	if r.URL.RawQuery != "" && r.URL.RawQuery != "view=workbench" {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid argument", "unknown delivery view", false)
		return
	}
	id, ok := pathID(w, r, "pipelineId")
	if !ok {
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	if r.URL.RawQuery == "view=workbench" {
		state, err := v.config.Mainline.Workbench(r.Context(), a, id)
		writeDelivery(w, r, state, err)
		return
	}
	state, err := v.config.Mainline.Read(r.Context(), a, id)
	writeDelivery(w, r, state, err)
}

func (v *handler) activateDelivery(w http.ResponseWriter, r *http.Request) {
	mutateDelivery(v, w, r, iam.ActionDevOpsPipelineActivate, func(a port.Authorization, id devops.ResourceID, e domain.Enrollment) (any, error) {
		return e, v.config.Mainline.Activate(r.Context(), a, id, e)
	})
}
func (v *handler) transition(w http.ResponseWriter, r *http.Request) {
	mutateDelivery(v, w, r, iam.ActionDevOpsPipelineActivate, func(a port.Authorization, id devops.ResourceID, s domain.SignedTransition) (any, error) {
		return v.config.Mainline.Report(r.Context(), a, id, s)
	})
}

func mutateDelivery[T any](v *handler, w http.ResponseWriter, r *http.Request, action iam.Action, apply func(port.Authorization, devops.ResourceID, T) (any, error)) {
	if !v.acceptEnvelope(w, r, http.MethodPost, true) {
		return
	}
	id, ok := pathID(w, r, "pipelineId")
	if !ok {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	q, ok := authorizationRequestFor(w, r, action, iam.ResourcePipeline, id, false)
	if !ok {
		return
	}
	var a port.Authorization
	if action == iam.ActionDevOpsPipelineRead {
		// Legacy executor owners can request rollback with activation alone.
		// A read denial is never authorization on an enforced project.
		var err error
		a, err = v.authorizer.Authorize(r.Context(), q)
		if errors.Is(err, port.ErrActionDenied) {
			q.Action = iam.ActionDevOpsPipelineActivate
			a, ok = v.decideAuthorization(w, r, q)
		} else if err != nil || port.ValidateDecision(a, q) != nil {
			writeAuthorizationError(w, requestID(r), err)
			return
		}
	} else {
		a, ok = v.decideAuthorization(w, r, q)
	}
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	body, ok := decodeJSON[T](w, r)
	if !ok {
		return
	}
	raw, err := json.Marshal(body)
	if err != nil || domain.ContentDigest(raw) != key {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid request digest", "Idempotency-Key must identify the canonical command", false)
		return
	}
	result, err := apply(a, id, body)
	if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}

func writeDelivery(w http.ResponseWriter, r *http.Request, result any, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, result)
	case errors.Is(err, domain.ErrPublicationDenied):
		writeProblem(w, requestID(r), 403, devops.ErrorForbidden, "Delivery denied", "the requested delivery is not authorized", false)
	case errors.Is(err, domain.ErrInvalidTeamTask):
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid team task", "check the project task action, parameters and revision", false)
	case errors.Is(err, domain.ErrDevelopment):
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid development task", "check the task action, title and revision", false)
	case errors.Is(err, domain.ErrNoTaskCommit):
		writeProblem(w, requestID(r), 412, devops.ErrorPreconditionFailed, "No new task commit", "push a new commit to the development branch", false)
	case errors.Is(err, domain.ErrTeamTaskConflict):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Team task changed", "reload project tasks and verify the selected versions", false)
	case errors.Is(err, domain.ErrInvalidRisk):
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid risk follow-up", "check the risk selection, version, action and single-line reason", false)
	case errors.Is(err, domain.ErrRiskConflict):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Risk changed", "reload the complete project window and confirm the original request", false)
	case errors.Is(err, domain.ErrInvalidFlow):
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid release flow", "check the graph, pipeline bindings and command", false)
	case errors.Is(err, mainline.ErrStale), errors.Is(err, domain.ErrFlowConflict):
		writeProblem(w, requestID(r), 409, devops.ErrorConflict, "Delivery changed", "reload the delivery and verify the active revision", false)
	default:
		writeProblem(w, requestID(r), 503, devops.ErrorUnavailable, "Delivery unavailable", "the delivery workflow is unavailable", true)
	}
}

func (v *handler) executors(w http.ResponseWriter, r *http.Request) {
	observe := r.Method == http.MethodPost
	method, action := http.MethodGet, iam.ActionDevOpsSourceConnectionRead
	if observe {
		method, action = http.MethodPost, iam.ActionDevOpsSourceConnectionUpdate
	}
	if !v.acceptEnvelope(w, r, method, observe) {
		return
	}
	id, ok := pathID(w, r, "sourceConnectionId")
	if !ok {
		return
	}
	a, ok := v.authorize(w, r, action, iam.ResourceSourceConnection, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	if !observe {
		out, err := v.config.Mainline.Pool(r.Context(), a, id)
		writeDelivery(w, r, out, err)
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	h, ok := decodeJSON[domain.ExecutorHeartbeat](w, r)
	if !ok {
		return
	}
	raw, err := json.Marshal(h)
	if err != nil || key != domain.ContentDigest(raw) {
		writeDelivery(w, r, nil, domain.ErrPublicationDenied)
		return
	}
	x, err := v.config.Mainline.Observe(r.Context(), a, id, h)
	writeDelivery(w, r, x, err)
}

func (v *handler) assignExecutor(w http.ResponseWriter, r *http.Request) {
	if !v.acceptEnvelope(w, r, http.MethodPost, true) {
		return
	}
	id, ok := pathID(w, r, "pipelineId")
	if !ok {
		return
	}
	if _, ok := idempotencyKey(w, r); !ok {
		return
	}
	a, ok := v.authorize(w, r, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id)
	if !ok {
		return
	}
	c, ok := decodeJSON[domain.ExecutorCommand](w, r)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	out, err := v.config.Mainline.Assign(r.Context(), a, id, c)
	writeDelivery(w, r, out, err)
}

func (v *handler) rollback(w http.ResponseWriter, r *http.Request) {
	mutateDelivery(v, w, r, iam.ActionDevOpsPipelineRead, func(a port.Authorization, id devops.ResourceID, c domain.RollbackRequest) (any, error) {
		return c, v.config.Mainline.RequestRollback(r.Context(), a, id, c, func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
			return v.authorizeRelated(r, a, action, kind, target)
		})
	})
}

func (v *handler) capacity(w http.ResponseWriter, r *http.Request) {
	v.environment(w, r, "capacity")
}
func (v *handler) register(w http.ResponseWriter, r *http.Request) {
	v.environment(w, r, "register")
}
func (v *handler) configurePool(w http.ResponseWriter, r *http.Request) {
	v.environment(w, r, "pool")
}
func (v *handler) poolRole(purpose iam.Action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { v.managePoolRole(w, r, purpose) }
}
func (v *handler) manageRouteRole(purpose iam.Action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		method := http.MethodGet
		if r.Method == http.MethodPost {
			method = http.MethodPost
		}
		if !v.acceptEnvelope(w, r, method, method == http.MethodPost) {
			return
		}
		id, ok := pathID(w, r, "pipelineId")
		if !ok {
			return
		}
		var cmd mainline.RouteDelegationCommand
		var key string
		if method == http.MethodPost {
			key, ok = idempotencyKey(w, r)
			if !ok {
				return
			}
			fields, valid := decodeJSON[map[string]json.RawMessage](w, r)
			if !valid {
				return
			}
			// Preserve exact field presence, even for null or an empty extra value.
			if json.Unmarshal(fields["action"], &cmd.Action) != nil {
				writeDelivery(w, r, nil, domain.ErrInvalidFlow)
				return
			}
			expected := 4
			if mainline.HostingPermission(purpose) && cmd.Action == "BIND" {
				if purpose != iam.ActionDevOpsRouteHostingObserve {
					expected++
					if devops.Decode(bytes.NewReader(fields["targetScope"]), &cmd.TargetScope) != nil || cmd.TargetScope == nil {
						writeDelivery(w, r, nil, domain.ErrInvalidFlow)
						return
					}
				}
				expected++
				if json.Unmarshal(fields["targetBindingId"], &cmd.TargetBinding) != nil || cmd.TargetBinding == "" {
					writeDelivery(w, r, nil, domain.ErrInvalidFlow)
					return
				}
			}
			if len(fields) != expected ||
				json.Unmarshal(fields["workloadId"], &cmd.Workload) != nil || json.Unmarshal(fields["expectedVersion"], &cmd.Version) != nil ||
				cmd.Action == "BIND" && json.Unmarshal(fields["templateDigest"], &cmd.TemplateDigest) != nil ||
				cmd.Action != "BIND" && json.Unmarshal(fields["bindingId"], &cmd.Binding) != nil {
				writeDelivery(w, r, nil, domain.ErrInvalidFlow)
				return
			}
		}
		read, ok := v.authorize(w, r, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if !ok {
			return
		}
		if v.config.Mainline == nil {
			writeDelivery(w, r, nil, mainline.ErrStale)
			return
		}
		var result any
		var err error
		if method == http.MethodGet {
			result, err = v.config.Mainline.PlanRouteRole(r.Context(), read, id, r.Header.Get("Authorization"), purpose)
		} else {
			activate, e := v.authorizeRelated(r, read, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id)
			if e != nil {
				writeAuthorizationError(w, requestID(r), e)
				return
			}
			result, err = v.config.Mainline.DelegateRouteRole(r.Context(), read, activate, id, r.Header.Get("Authorization"), key, cmd, purpose)
		}
		if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
			writeAuthorizationError(w, requestID(r), err)
			return
		}
		writeDelivery(w, r, result, err)
	}
}

func (v *handler) managePoolRole(w http.ResponseWriter, r *http.Request, purpose iam.Action) {
	method, action := http.MethodGet, iam.ActionDevOpsSourceConnectionRead
	if r.Method == http.MethodPost {
		method, action = http.MethodPost, iam.ActionDevOpsSourceConnectionUpdate
	}
	if !v.acceptEnvelope(w, r, method, method == http.MethodPost) {
		return
	}
	id, ok := pathID(w, r, "sourceConnectionId")
	if !ok {
		return
	}
	var command mainline.PoolDelegationCommand
	var key string
	if method == http.MethodPost {
		key, ok = idempotencyKey(w, r)
		if !ok {
			return
		}
		// Each command has exactly three fields. Retain presence so a null
		// or empty field from the other command cannot be silently dropped.
		fields, valid := decodeJSON[map[string]string](w, r)
		if !valid {
			return
		}
		if len(fields) != 3 {
			writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid delegation", "provide exactly the fields for the selected operation", false)
			return
		}
		command = mainline.PoolDelegationCommand{Action: fields["action"], Workload: fields["workloadId"],
			TemplateDigest: fields["templateDigest"], Binding: iam.WorkloadRoleBindingID(fields["bindingId"])}
	}
	a, ok := v.authorize(w, r, action, iam.ResourceSourceConnection, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	var result any
	var err error
	if method == http.MethodGet {
		result, err = v.config.Mainline.PlanPoolRole(r.Context(), a, id, r.Header.Get("Authorization"), purpose)
	} else {
		result, err = v.config.Mainline.DelegatePoolRole(r.Context(), a, id, r.Header.Get("Authorization"), key, command, purpose)
	}
	if errors.Is(err, domain.ErrInvalidFlow) {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid delegation", "check the workload, template, binding and operation", false)
		return
	}
	if errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	writeDelivery(w, r, result, err)
}

func (v *handler) environment(w http.ResponseWriter, r *http.Request, actionName string) {
	method, action := http.MethodGet, iam.ActionDevOpsSourceConnectionRead
	if actionName != "capacity" || r.Method == http.MethodPost {
		method, action = http.MethodPost, iam.ActionDevOpsSourceConnectionUpdate
	}
	if !v.acceptEnvelope(w, r, method, method == http.MethodPost) {
		return
	}
	id, ok := pathID(w, r, "sourceConnectionId")
	if !ok {
		return
	}
	a, ok := v.authorize(w, r, action, iam.ResourceSourceConnection, id)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	var h *domain.CapacityObservation
	if method == http.MethodPost {
		key, ok := idempotencyKey(w, r)
		if !ok {
			return
		}
		if actionName == "pool" {
			c, ok := decodeJSON[domain.PoolPolicy](w, r)
			if !ok {
				return
			}
			writeDelivery(w, r, c, v.config.Mainline.ConfigurePool(r.Context(), a, id, c))
			return
		}
		if actionName == "register" {
			c, ok := decodeJSON[domain.Registration](w, r)
			if !ok {
				return
			}
			out, err := v.config.Mainline.Register(r.Context(), a, id, c)
			writeDelivery(w, r, out, err)
			return
		}
		val, ok := decodeJSON[domain.CapacityObservation](w, r)
		if !ok {
			return
		}
		raw, err := json.Marshal(val)
		if err != nil || domain.ContentDigest(raw) != key {
			writeDelivery(w, r, nil, domain.ErrPublicationDenied)
			return
		}
		h = &val
	}
	out, err := v.config.Mainline.Capacities(r.Context(), a, id, h)
	writeDelivery(w, r, out, err)
}

func (v *handler) workspace(w http.ResponseWriter, r *http.Request, action iam.Action, kind iam.ResourceKind) {
	if !v.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	after := query.Get("after")
	if err != nil || r.URL.ForceQuery || (len(query) > 0 && (len(query) != 1 || len(query["after"]) != 1 || devops.ValidateID("after", after) != nil)) {
		writeProblem(w, requestID(r), 400, devops.ErrorInvalidArgument, "Invalid argument", "workspace cursor is invalid", false)
		return
	}
	a, ok := v.authorizeResource(w, r, action, kind, "collection", true)
	if !ok {
		return
	}
	if v.config.Mainline == nil {
		writeDelivery(w, r, nil, port.ErrAuthorizationUnavailable)
		return
	}
	page, err := v.config.Mainline.Workspace(r.Context(), a, devops.ResourceID(after), func(id devops.ResourceID) (bool, error) {
		_, err := v.authorizeMember(r, a, id)
		if errors.Is(err, port.ErrPermissionDenied) {
			return false, nil
		}
		if err != nil {
			return false, port.ErrAuthorizationUnavailable
		}
		return true, nil
	})
	writeDelivery(w, r, page, err)
}

func (v *handler) authorizeMember(r *http.Request, a port.Authorization, id devops.ResourceID) (port.Authorization, error) {
	return v.authorizeRelated(r, a, a.Action, a.Resource.Kind, id)
}

func (v *handler) authorizeRelated(r *http.Request, a port.Authorization, action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
	return v.authorizeRelatedResource(r, a, action, kind, id, false)
}

func (v *handler) authorizeRelatedResource(r *http.Request, a port.Authorization, action iam.Action, kind iam.ResourceKind, id devops.ResourceID, list bool) (port.Authorization, error) {
	check := port.AuthorizationRequest{Credential: r.Header.Get("Authorization"), Action: action, List: list,
		Resource: iam.ResourceReference{Kind: kind, ID: string(id)}, RequestID: a.RequestID, CorrelationID: a.CorrelationID, TraceParent: a.TraceParent}
	instance, err := v.authorizer.Authorize(r.Context(), check)
	if err != nil {
		return port.Authorization{}, err
	}
	if port.ValidateDecision(instance, check) != nil || instance.TenantID != a.TenantID || instance.Subject != a.Subject {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	return instance, nil
}
