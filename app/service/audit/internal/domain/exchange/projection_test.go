package exchange

import (
	"bytes"
	"encoding/json"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	"strings"
	"testing"
	"time"
)

func TestStableClosedProjection(t *testing.T) {
	e := auditv1.Event{APIVersion: auditv1.APIVersion, Kind: "AuditEvent", EventID: "evt-101", TenantID: "account-1",
		Actor: auditv1.ActorReference{ID: "actor-1", Type: auditv1.ActorUser}, IAMDecisionID: "decision-1",
		Action: auditv1.ActionManagedServiceInstallationCreated, Target: auditv1.TargetReference{Kind: auditv1.TargetServiceInstallation, ID: "mysql-42"},
		Result: auditv1.ResultAccepted, OperationID: "op-17", RequestID: "request-1", CorrelationID: "correlation-1",
		RequestDigest: "sha256:" + strings.Repeat("a", 64), OccurredAt: time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)}
	view, err := Project("s7a", auditv1.SourcePaaS, e)
	want := `{"specversion":"1.0","source":"urn:matrix:source:s7a","id":"evt-101","type":"com.xiak.matrix.installation.created.v1","subject":"service-installations/mysql-42","time":"2026-10-01T08:00:00Z","dataschema":"urn:matrix:schema:installation-created:1.0.0","datacontenttype":"application/json","data":{"result":"ACCEPTED","operationRef":"op-17"}}`
	b, _ := json.Marshal(view)
	if err != nil || string(b) != want {
		t.Fatalf("v1 contract %s %v", b, err)
	}
	if _, err := Project("s7a", auditv1.SourceDevOps, e); err == nil {
		t.Fatal("wrong producer")
	}
	e.EventID = "evt-102"
	e.Action = auditv1.ActionManagedServiceInstallationReady
	e.Result = auditv1.ResultSucceeded
	e.OperationID = ""
	ready, err := Project("s7a", auditv1.SourcePaaS, e)
	if err != nil || ready.Type != "com.xiak.matrix.installation.ready.v1" || ready.Data.OperationRef != "" || ready.Subject != view.Subject {
		t.Fatal(ready, err)
	}
	e.Actor = auditv1.ActorReference{Type: auditv1.ActorSystem, ID: "system-devops-run-worker"}
	e.Action = auditv1.ActionDevOpsPipelineRunCompleted
	e.IAMDecisionID = ""
	e.OperationID = "run-7:terminal:42"
	e.Target = auditv1.TargetReference{Kind: auditv1.TargetPipelineRun, ID: "run-7"}
	for outcome, reason := range map[auditv1.Outcome]auditv1.Reason{
		auditv1.OutcomeSucceeded: auditv1.ReasonCompleted, auditv1.OutcomeFailed: auditv1.ReasonVerificationFailed,
		auditv1.OutcomeCancelled: auditv1.ReasonCancelled, auditv1.OutcomeManualIntervention: auditv1.ReasonReconciliationExhausted,
	} {
		e.Outcome, e.Reason = outcome, reason
		v, err := Project("devops", auditv1.SourceDevOps, e)
		if err != nil || v.Data.Outcome != outcome || v.Data.Reason != reason || v.Data.Result != auditv1.ResultSucceeded || v.Data.OperationRef != "" {
			t.Fatal(v, err)
		}
		replay, _ := Project("devops", auditv1.SourceDevOps, e)
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(replay)
		if !bytes.Equal(a, b) || bytes.Contains(a, []byte("actor-")) || bytes.Contains(a, []byte("request-")) || bytes.Contains(a, []byte("account-")) {
			t.Fatal("unstable or unredacted")
		}
	}
	e.Reason = auditv1.ReasonCompleted
	e.Outcome = auditv1.OutcomeFailed
	if _, err := Project("devops", auditv1.SourceDevOps, e); err == nil {
		t.Fatal("contradictory outcome")
	}
}
