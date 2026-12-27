package nethttp

import (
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
	mutateDelivery(v, w, r, func(a port.Authorization, id devops.ResourceID, e domain.Enrollment) (any, error) {
		return e, v.config.Mainline.Activate(r.Context(), a, id, e)
	})
}
func (v *handler) transition(w http.ResponseWriter, r *http.Request) {
	mutateDelivery(v, w, r, func(a port.Authorization, id devops.ResourceID, s domain.SignedTransition) (any, error) {
		return v.config.Mainline.Report(r.Context(), a, id, s)
	})
}

func mutateDelivery[T any](v *handler, w http.ResponseWriter, r *http.Request, apply func(port.Authorization, devops.ResourceID, T) (any, error)) {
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
	a, ok := v.authorize(w, r, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id)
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
	writeDelivery(w, r, result, err)
}

func writeDelivery(w http.ResponseWriter, r *http.Request, result any, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, result)
	case errors.Is(err, domain.ErrPublicationDenied):
		writeProblem(w, requestID(r), 403, devops.ErrorForbidden, "Delivery denied", "the requested delivery is not authorized", false)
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
	mutateDelivery(v, w, r, func(a port.Authorization, id devops.ResourceID, c domain.RollbackRequest) (any, error) {
		return c, v.config.Mainline.RequestRollback(r.Context(), a, id, c)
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
func (v *handler) poolDelegation(w http.ResponseWriter, r *http.Request) {
	v.poolRole(w, r, iam.ActionDevOpsExecutorPoolDiscover)
}
func (v *handler) poolHeartbeat(w http.ResponseWriter, r *http.Request) {
	v.poolRole(w, r, iam.ActionDevOpsExecutorPoolHeartbeat)
}
func (v *handler) poolRole(w http.ResponseWriter, r *http.Request, purpose iam.Action) {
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
	check := port.AuthorizationRequest{Credential: r.Header.Get("Authorization"), Action: action,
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
