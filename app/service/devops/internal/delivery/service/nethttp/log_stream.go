package nethttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	v1 "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
)

const maxStreamPages = 4

type insightFrame struct {
	Node            *v1.VerificationLogNode `json:"node,omitempty"`
	Type            string                  `json:"type"`
	RunID           v1.ResourceID           `json:"runId"`
	Stage           string                  `json:"stage"`
	Source          string                  `json:"source"`
	Format          string                  `json:"format"`
	ThroughSequence uint64                  `json:"throughSequence"`
	State           v1.PipelineRunState     `json:"state"`
	ObservedAt      time.Time               `json:"observedAt"`
	Markdown        string                  `json:"markdown"`
}

// A repository controls every byte of a log, including text that looks like
// a protocol frame. Only typed, validated facts feed the platform narrative.
func verificationInsight(s runcontrol.LogSnapshot, lang string) insightFrame {
	p := s.Page
	tr := func(zh, en string) string {
		if lang == "zh-CN" {
			return zh
		}
		return en
	}
	var md strings.Builder
	if n := p.Node; n != nil {
		fmt.Fprintf(&md, tr("### `%s` · 第 %d 次\n\n", "### `%s` · Attempt %d\n\n"), n.Key(), n.Attempt)
	} else {
		fmt.Fprintf(&md, tr("### MR 检查 · %s\n\n", "### MR check · %s\n\n"), "`"+string(s.Status.State)+"`")
		if s.Status.Reason != "" {
			fmt.Fprintf(&md, tr("- **状态原因** `%s`\n", "- **Reason** `%s`\n"), s.Status.Reason)
		}
	}
	switch {
	case p.Truncated:
		md.WriteString(tr("- 部分输出已过保留期，记录不完整。\n", "- Some output has expired. The evidence is incomplete.\n"))
	case len(p.Chunks) == 0 && p.NextSequence == 0:
		md.WriteString(tr("- 尚无已归档的核验输出。\n", "- No verification output has been archived yet.\n"))
	}
	if p.NextSequence > 0 {
		fmt.Fprintf(&md, tr("- **已读至** 日志块 `%d`\n", "- **Read through** log chunk `%d`\n"), p.NextSequence)
	}
	if len(p.Chunks) > 0 {
		for i := 0; i < len(p.Chunks); {
			j := i + 1
			for j < len(p.Chunks) && p.Chunks[j].Node() == p.Chunks[i].Node() {
				j++
			}
			fmt.Fprintf(&md, tr("- 本页 `%s` 记录 %d 个日志块\n", "- `%s` on this page · %d chunks\n"), p.Chunks[i].Node().Key(), j-i)
			i = j
		}
	}
	// A sibling can fail after the selected node passed. The run state
	// remains explicit on the wire and is never a node verdict.
	frame := insightFrame{Type: "INSIGHT", RunID: p.RunID, Node: p.Node, Stage: "VERIFY", Source: "MATRIX", Format: "MARKDOWN", ThroughSequence: p.NextSequence, State: s.Status.State, ObservedAt: p.ReadAt}
	if p.Node != nil {
		md.WriteString(tr("\n仅解读本节点本次尝试的归档输出。", "\nOnly archived output for this task and attempt is included."))
		frame.Markdown = md.String()
		return frame
	}
	switch s.Status.State {
	case v1.PipelineRunQueued, v1.PipelineRunFetching:
		md.WriteString(tr("\n核验尚未开始，可在检查耗时中核对排队和取源。", "\nVerification has not started. Check queue and source timings."))
	case v1.PipelineRunVerifying:
		md.WriteString(tr("\n解读仅覆盖已归档的输出。", "\nOnly archived output is included in this summary."))
	case v1.PipelineRunReporting:
		md.WriteString(tr("\n正在向代码仓库回写检查结果。", "\nReporting the check result to the repository."))
	case v1.PipelineRunFailed:
		if s.Status.Reason == v1.PipelineRunReasonVerificationFailed {
			md.WriteString(tr("\n先核对失败步骤和该次提交，再决定是否重新验证。", "\nReview the failed step and this commit before retrying."))
		}
	case v1.PipelineRunSucceeded:
		md.WriteString(tr("\n本次检查已通过。合并、发行和部署分别以对应回执为准。", "\nThis check passed. Verify merge, release and deployment separately."))
	case v1.PipelineRunManualIntervention, v1.PipelineRunReconciling:
		md.WriteString(tr("\n外部结果待核对。请先查看原始回执，避免重复执行。", "\nVerify the original receipt before repeating this operation."))
	}
	frame.Markdown = md.String()
	return frame
}

func (h *handler) pipelineRunLogStream(w http.ResponseWriter, r *http.Request) {
	if !h.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	id, ok := pipelineRunPathID(w, r)
	if !ok {
		return
	}
	raw, language, split := strings.Cut(r.URL.RawQuery, "&lang=")
	n, prefix := strings.CutPrefix(raw, "afterSequence=")
	cursor, valid := parseLogSequence(n)
	lang, selector, selected := strings.Cut(language, "&node=")
	var node *v1.VerificationLogNode
	if selected {
		task, attempt, _ := strings.Cut(selector, "&attempt=")
		node, ok = parseLogNode(task, attempt)
	}
	if !split || !prefix || !valid || !ok || (lang != "zh-CN" && lang != "en") {
		writeProblem(w, requestID(r), 400, v1.ErrorInvalidArgument, "Invalid argument", "expected afterSequence, lang and optionally node then attempt", false)
		return
	}
	req, ok := authorizationRequestFor(w, r, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, id, false)
	if !ok {
		return
	}
	// No open database transaction or connection during waits or network writes.
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	controller := http.NewResponseController(w)
	end := func(reason string) {
		if ctx.Err() != nil {
			return
		}
		_ = json.NewEncoder(w).Encode(struct {
			Type         string                  `json:"type"`
			RunID        v1.ResourceID           `json:"runId"`
			NextSequence uint64                  `json:"nextSequence"`
			Reason       string                  `json:"reason"`
			Node         *v1.VerificationLogNode `json:"node,omitempty"`
		}{"END", id, cursor, reason, node})
	}
	var owner port.Authorization
	var waited time.Duration
	for i := 0; i < maxStreamPages; i++ {
		if ctx.Err() != nil {
			return
		}
		run, err := h.streamDecision(ctx, req)
		var log port.Authorization
		if err == nil {
			logsReq := req
			logsReq.Action = iam.ActionDevOpsLogRead
			log, err = h.streamDecision(ctx, logsReq)
		}
		if err == nil && (run.TenantID != log.TenantID || run.Subject != log.Subject ||
			(i > 0 && (owner.Subject != run.Subject || owner.TenantID != run.TenantID))) {
			err = port.ErrPermissionDenied
		}
		var snapshot runcontrol.LogSnapshot
		authFailure := err != nil
		if err == nil {
			snapshot, err = h.runControl.ObserveLogs(ctx, runcontrol.LogQuery{Authorization: log, RunID: id, AfterSequence: cursor, Node: node}, run)
		}
		var pair bytes.Buffer
		if err == nil {
			var previews []v1.VerificationLogPreview
			if snapshot.Status.State == v1.PipelineRunVerifying && !snapshot.NodeClosed {
				previews = h.config.Mainline.LogPreviews(ctx, log.TenantID, id, snapshot.Page.ReadAt, node)
			}
			err = encodeObservation(&pair, snapshot, id, cursor, lang, node, previews)
		}
		if err != nil {
			switch {
			case i == 0 && authFailure:
				writeAuthorizationError(w, requestID(r), err)
			case i == 0:
				writeWorkflowError(w, requestID(r), err)
			case errors.Is(err, port.ErrUnauthenticated) || errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, runcontrol.ErrNotFound):
				end("DENIED")
			default:
				end("UNAVAILABLE")
			}
			return
		}
		if i == 0 {
			owner = run
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("X-Accel-Buffering", "no")
			w.Header().Set("Cache-Control", "no-store, no-transform")
		}
		if ctx.Err() != nil {
			return
		}
		if _, err = w.Write(pair.Bytes()); err != nil {
			return
		}
		cursor = snapshot.Page.NextSequence
		if !snapshot.Page.HasMore && (snapshot.Status.CompletedAt != nil || snapshot.NodeClosed) {
			end("COMPLETE")
			return
		}
		if i == maxStreamPages-1 || waited >= 6*time.Second {
			break
		}
		if err = controller.Flush(); err != nil {
			return
		}
		if !snapshot.Page.HasMore {
			delay := 2 * time.Second
			if waited > 0 {
				delay = 4 * time.Second
			}
			waited += delay
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}
	end("CONTINUE")
}

func (h *handler) streamDecision(ctx context.Context, req port.AuthorizationRequest) (port.Authorization, error) {
	a, err := h.authorizer.Authorize(ctx, req)
	if err != nil {
		return port.Authorization{}, err
	}
	if err := port.ValidateDecision(a, req); err != nil {
		return port.Authorization{}, err
	}
	return a, nil
}

func encodeObservation(dst *bytes.Buffer, s runcontrol.LogSnapshot, id v1.ResourceID, after uint64, lang string, node *v1.VerificationLogNode, previews []v1.VerificationLogPreview) error {
	if s.Page.RunID != id || s.Page.AfterSequence != after || v1.ValidatePipelineRunLogPage(s.Page) != nil || v1.ValidatePipelineRunStatus(s.Status) != nil {
		return errors.New("invalid log observation")
	}
	if (node == nil) != (s.Page.Node == nil) || node != nil && *node != *s.Page.Node || node == nil && s.NodeClosed {
		return errors.New("mismatched log selection")
	}
	if len(previews) > v1.MaxVerificationNodes {
		return errors.New("too many log previews")
	}
	seen := map[string]bool{}
	for _, p := range previews {
		if v1.ValidateVerificationLogPreview(p) != nil || seen[p.Node.Key()] {
			return errors.New("invalid node preview")
		}
		seen[p.Node.Key()] = true
	}
	if node != nil && len(previews) != 0 && (len(previews) != 1 || previews[0].Node != *node ||
		len(s.Page.Chunks) > 0 || s.Page.Truncated || s.NodeClosed) {
		return errors.New("mismatched node preview")
	}
	encoder := json.NewEncoder(dst)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(struct {
		Type     string                      `json:"type"`
		Page     v1.PipelineRunLogPage       `json:"page"`
		Previews []v1.VerificationLogPreview `json:"previews,omitempty"`
	}{"PAGE", s.Page, previews}); err != nil || int64(dst.Len()) > v1.FixedMaxLogPageBytes+32+int64(len(previews))*(6*v1.FixedMaxLogPreviewBytes+512) {
		return errors.New("invalid log frame")
	}
	return encoder.Encode(verificationInsight(s, lang))
}
