package audithttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/auditdispatch"
)

func TestClientRequiresExactAuditReadiness(t *testing.T) {
	state := auditv1.ReadinessReady
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/ready" {
			t.Fatalf("Audit readiness request=%s %s", request.Method, request.URL)
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(auditv1.Readiness{
			APIVersion: auditv1.APIVersion, Kind: "Readiness", State: state,
			SchemaVersion: 1, CheckedAt: time.Date(2026, 8, 26, 19, 0, 0, 0, time.UTC),
		})
	}))
	defer server.Close()
	client, err := NewClient(Config{
		Endpoint: server.URL, Credential: auditClientSecret(t, "iam-producer-credential"),
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("create Audit HTTP client: %v", err)
	}
	if err := client.Ready(context.Background()); err != nil {
		t.Fatalf("ready Audit client: %v", err)
	}
	state = auditv1.ReadinessNotReady
	if err := client.Ready(context.Background()); !errors.Is(err, auditdispatch.ErrIngestUnavailable) {
		t.Fatalf("not-ready Audit error=%v", err)
	}
}

func TestClientDeliversIAMEventAndAcceptsOnlyExactAuditResult(t *testing.T) {
	event, record := auditFixture(t)
	outcome := auditv1.IngestionAccepted
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/v1/events" ||
			request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer iam-producer-credential" ||
			request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Audit ingest request method=%s url=%s headers=%#v", request.Method, request.URL, request.Header)
		}
		var submitted auditv1.Event
		if err := auditv1.DecodeRequest(request.Body, &submitted); err != nil || submitted != event {
			t.Errorf("Audit submitted event=%#v err=%v", submitted, err)
		}
		response.Header().Set("Content-Type", "application/json")
		status := http.StatusCreated
		if outcome == auditv1.IngestionDuplicate {
			status = http.StatusOK
		}
		response.WriteHeader(status)
		_ = json.NewEncoder(response).Encode(auditv1.IngestionResult{
			APIVersion: auditv1.APIVersion,
			Kind:       "IngestionResult",
			Outcome:    outcome,
			Record:     record,
		})
	}))
	defer server.Close()
	client, err := NewClient(Config{
		Endpoint: server.URL, Credential: auditClientSecret(t, "iam-producer-credential"),
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("create Audit HTTP client: %v", err)
	}
	if err := client.Ingest(context.Background(), event); err != nil {
		t.Fatalf("deliver new IAM Audit event: %v", err)
	}
	outcome = auditv1.IngestionDuplicate
	if err := client.Ingest(context.Background(), event); err != nil {
		t.Fatalf("deliver duplicate IAM Audit event: %v", err)
	}
	record.Event.RequestID = "request-substituted"
	if err := client.Ingest(context.Background(), event); !errors.Is(err, auditdispatch.ErrIngestUnavailable) {
		t.Fatalf("substituted Audit result error=%v", err)
	}
}

func TestClientClassifiesAuditFailuresWithoutLeakingResponsesOrRedirecting(t *testing.T) {
	event, _ := auditFixture(t)
	redirectCalls := 0
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectCalls++
	}))
	defer redirectTarget.Close()
	status := http.StatusTemporaryRedirect
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if status == http.StatusTemporaryRedirect {
			response.Header().Set("Location", redirectTarget.URL)
		}
		response.Header().Set("Content-Type", "application/problem+json")
		response.WriteHeader(status)
		_, _ = response.Write([]byte(`{"detail":"native credential=do-not-leak"}`))
	}))
	defer server.Close()
	client, err := NewClient(Config{
		Endpoint: server.URL, Credential: auditClientSecret(t, "iam-producer-credential"),
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("create Audit HTTP client: %v", err)
	}
	tests := []struct {
		status int
		want   error
	}{
		{http.StatusTemporaryRedirect, auditdispatch.ErrIngestUnavailable},
		{http.StatusUnauthorized, auditdispatch.ErrIngestUnauthenticated},
		{http.StatusUnprocessableEntity, auditdispatch.ErrIngestInvalid},
		{http.StatusConflict, auditdispatch.ErrIngestConflict},
		{http.StatusServiceUnavailable, auditdispatch.ErrIngestUnavailable},
	}
	for _, test := range tests {
		status = test.status
		err := client.Ingest(context.Background(), event)
		if !errors.Is(err, test.want) || strings.Contains(err.Error(), "do-not-leak") {
			t.Fatalf("Audit status=%d error=%v want=%v", status, err, test.want)
		}
	}
	if redirectCalls != 0 {
		t.Fatalf("Audit client followed credential redirect %d times", redirectCalls)
	}
}

func TestBatchRequiresEveryCommittedReceiptInOrder(t *testing.T) {
	first, record := auditFixture(t)
	second := first
	second.EventID = "other-event"
	next := record
	next.Event = second
	next.Sequence++
	next.PreviousHash = record.RecordHash
	next.RecordHash = "sha256:" + strings.Repeat("5", 64)
	a := auditv1.IngestionResult{APIVersion: auditv1.APIVersion, Kind: "IngestionResult", Record: record, Outcome: auditv1.IngestionDuplicate}
	b := auditv1.IngestionResult{APIVersion: auditv1.APIVersion, Kind: "IngestionResult", Record: next, Outcome: auditv1.IngestionAccepted}
	input := auditv1.IngestBatchRequest{Events: []auditv1.Event{first, second}}
	for _, test := range []struct {
		name     string
		receipts []auditv1.IngestionResult
		ok       bool
	}{
		{"complete", []auditv1.IngestionResult{a, b}, true},
		{"partial", []auditv1.IngestionResult{a}, false},
		{"reordered", []auditv1.IngestionResult{b, a}, false},
		{"wrong event", []auditv1.IngestionResult{a, a}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request auditv1.IngestBatchRequest
				if r.Method != http.MethodPost || r.URL.Path != "/v1/events:ingestBatch" || r.Header.Get("Authorization") != "Bearer iam-producer-credential" ||
					auditv1.DecodeRequest(r.Body, &request) != nil || len(request.Events) != 2 || !request.Events[0].Equal(first) || !request.Events[1].Equal(second) {
					t.Error("unauthenticated or incorrect batch request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(auditv1.IngestBatchResult{APIVersion: auditv1.APIVersion, Kind: "IngestBatchResult", Results: test.receipts})
			}))
			defer server.Close()
			client, err := NewClient(Config{Endpoint: server.URL, Credential: auditClientSecret(t, "iam-producer-credential"), HTTPClient: server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.IngestBatch(context.Background(), input); (err == nil) != test.ok {
				t.Fatalf("batch error=%v", err)
			}
		})
	}
}

func auditFixture(t *testing.T) (auditv1.Event, auditv1.AuditRecord) {
	t.Helper()
	now := time.Date(2026, 8, 26, 19, 20, 21, 123000, time.UTC)
	event := auditv1.Event{
		APIVersion: auditv1.APIVersion,
		Kind:       "AuditEvent",
		EventID:    "event-iam-client",
		TenantID:   "organization-example",
		Actor:      auditv1.ActorReference{Type: auditv1.ActorSystem, ID: "iam-bootstrap"},
		Action:     auditv1.ActionIAMBootstrapApplied,
		Target:     auditv1.TargetReference{Kind: auditv1.TargetInstallation, ID: "installation-example"},
		Result:     auditv1.ResultSucceeded,
		RequestDigest: "sha256:0123456789abcdef0123456789abcdef" +
			"0123456789abcdef0123456789abcdef",
		RequestID:     "request-iam-client",
		CorrelationID: "request-iam-client",
		OccurredAt:    now,
	}
	record := auditv1.AuditRecord{
		APIVersion:    auditv1.APIVersion,
		Kind:          "AuditRecord",
		Source:        auditv1.SourceIAM,
		Sequence:      1,
		Event:         event,
		ContentDigest: "sha256:" + strings.Repeat("3", 64),
		PreviousHash:  "sha256:" + strings.Repeat("0", 64),
		RecordHash:    "sha256:" + strings.Repeat("4", 64),
		IngestedAt:    now,
		Retention:     auditv1.RetentionIndefinite,
	}
	return event, record
}

func auditClientSecret(t *testing.T, value string) iamv1.Secret {
	t.Helper()
	secret, err := iamv1.NewSecret(value)
	if err != nil {
		t.Fatalf("create Audit HTTP client secret: %v", err)
	}
	return secret
}
