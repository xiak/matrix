package nethttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
)

func (value *handler) pipelineRun(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	id, ok := pipelineRunPathID(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(
		response, request, iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, id,
	)
	if !ok {
		return
	}
	run, err := value.runControl.Get(request.Context(), runcontrol.GetQuery{
		Authorization: authorization, RunID: id,
	})
	writeResource(
		response, request, run.Status.ResourceVersion, run,
		devopsv1.ValidatePipelineRun, err,
	)
}

func (value *handler) pipelineRunLogs(response http.ResponseWriter, request *http.Request) {
	if !value.acceptQueryEnvelope(response, request, http.MethodGet) {
		return
	}
	id, ok := pipelineRunPathID(response, request)
	if !ok {
		return
	}
	query, ok := pipelineRunLogQuery(request.URL.RawQuery)
	if !ok {
		writeProblem(response, requestID(request), http.StatusBadRequest, devopsv1.ErrorInvalidArgument, "Invalid argument", "Invalid log cursor or node selection", false)
		return
	}
	authorization, ok := value.authorize(
		response, request, iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, id,
	)
	if !ok {
		return
	}
	query.Authorization, query.RunID = authorization, id
	page, err := value.runControl.Logs(request.Context(), query)
	writePipelineRunLogPage(response, request, page, err)
}

func (value *handler) pipelineRunCancellation(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPost, false) {
		return
	}
	id, ok := pipelineRunPathID(response, request)
	if !ok {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(
		response, request, iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, id,
	)
	if !ok {
		return
	}
	result, err := value.runControl.Cancel(request.Context(), runcontrol.CancelCommand{
		Authorization: authorization, RunID: id,
		ExpectedResourceVersion: version, IdempotencyKey: key,
	})
	writeMutation(
		response, request, http.StatusOK, "", result.Value.Status.ResourceVersion,
		result.Value, devopsv1.ValidatePipelineRun, err,
	)
}

func (value *handler) pipelineRunReplay(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPost, false) {
		return
	}
	id, ok := pipelineRunPathID(response, request)
	if !ok {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(
		response, request, iamv1.ActionDevOpsRunReplay, iamv1.ResourcePipelineRun, id,
	)
	if !ok {
		return
	}
	result, err := value.runControl.Replay(request.Context(), runcontrol.ReplayCommand{
		Authorization: authorization, SourceRunID: id,
		ExpectedResourceVersion: version, IdempotencyKey: key,
	})
	location := ""
	if err == nil {
		location = "/v1/runs/" + string(result.Value.ID)
	}
	writeMutation(
		response, request, http.StatusCreated, location, result.Value.Status.ResourceVersion,
		result.Value, devopsv1.ValidatePipelineRun, err,
	)
}

func pipelineRunPathID(
	response http.ResponseWriter,
	request *http.Request,
) (devopsv1.ResourceID, bool) {
	id := devopsv1.ResourceID(request.PathValue("runId"))
	if devopsv1.ValidatePipelineRunID("runId", id) != nil {
		writeProblem(response, requestID(request), http.StatusBadRequest,
			devopsv1.ErrorInvalidArgument, "Invalid argument", "runId is invalid", false)
		return "", false
	}
	return id, true
}

// Keep the existing canonical decimal cursor. An optional task and VERIFY
// attempt always travel together, regardless of query parameter order.
func pipelineRunLogQuery(raw string) (runcontrol.LogQuery, bool) {
	var q runcontrol.LogQuery
	if raw == "" {
		return q, true
	}
	if len(raw) > 64 {
		return q, false
	}
	fields := map[string]string{}
	for part := range strings.SplitSeq(raw, "&") {
		key, value, ok := strings.Cut(part, "=")
		if !ok || value == "" || fields[key] != "" || (key != "afterSequence" && key != "node" && key != "attempt") {
			return q, false
		}
		fields[key] = value
	}
	if v := fields["afterSequence"]; v != "" {
		n, ok := parseLogSequence(v)
		if !ok {
			return q, false
		}
		q.AfterSequence = n
	}
	if fields["node"] != "" || fields["attempt"] != "" {
		var ok bool
		q.Node, ok = parseLogNode(fields["node"], fields["attempt"])
		if !ok {
			return q, false
		}
	}
	return q, true
}

func parseLogNode(task, attempt string) (*devopsv1.VerificationLogNode, bool) {
	n, ok := parseLogSequence(attempt)
	node := &devopsv1.VerificationLogNode{Task: devopsv1.VerificationStepKind(task), Attempt: uint32(n)}
	if devopsv1.ValidScriptNodeID(task) {
		node.Task, node.NodeID = devopsv1.SourceFileSize, task
	}
	return node, ok && devopsv1.ValidateVerificationLogNode(node) == nil
}

func parseLogSequence(value string) (uint64, bool) {
	parsed, err := strconv.ParseUint(value, 10, 64)
	return parsed, err == nil && parsed <= uint64(devopsv1.FixedMaxLogBytes) && strconv.FormatUint(parsed, 10) == value
}

func writePipelineRunLogPage(
	response http.ResponseWriter,
	request *http.Request,
	page devopsv1.PipelineRunLogPage,
	err error,
) {
	if err != nil {
		writeWorkflowError(response, requestID(request), err)
		return
	}
	if devopsv1.ValidatePipelineRunLogPage(page) != nil {
		writeProblem(response, requestID(request), http.StatusInternalServerError,
			devopsv1.ErrorInternal, "Internal error", "the DevOps response could not be normalized", true)
		return
	}
	var document bytes.Buffer
	encoder := json.NewEncoder(&document)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(page) != nil || int64(document.Len()) > devopsv1.FixedMaxLogPageBytes {
		writeProblem(response, requestID(request), http.StatusInternalServerError,
			devopsv1.ErrorInternal, "Internal error", "the DevOps response exceeded its public bound", true)
		return
	}
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write(document.Bytes())
}
