package auditdispatch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

func TestDispatchClassifiesDeliveryWithoutLosingTheClaim(t *testing.T) {
	tests := []struct {
		name       string
		attempts   int
		delivery   error
		outcome    Outcome
		errorCode  string
		retryDelay time.Duration
	}{
		{name: "delivered", attempts: 1, outcome: OutcomeDelivered},
		{name: "unavailable retries", attempts: 1, delivery: ErrIngestUnavailable, outcome: OutcomeRetry, retryDelay: time.Second},
		{name: "retry exhausts", attempts: 3, delivery: ErrIngestUnavailable, outcome: OutcomeDeadLetter, errorCode: "audit.delivery.exhausted"},
		{name: "authentication is terminal", attempts: 1, delivery: ErrIngestUnauthenticated, outcome: OutcomeDeadLetter, errorCode: "audit.delivery.rejected"},
		{name: "changed replay is terminal", attempts: 1, delivery: ErrIngestConflict, outcome: OutcomeDeadLetter, errorCode: "audit.delivery.rejected"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &dispatchRepository{claim: dispatchClaim(test.attempts)}
			ingestor := &dispatchIngestor{err: test.delivery}
			usecase, err := NewUsecase(repository, ingestor, Config{
				WorkerID:        "iam-audit-worker",
				LeaseDuration:   10 * time.Second,
				DeliveryTimeout: 5 * time.Second,
				InitialBackoff:  time.Second,
				MaxBackoff:      4 * time.Second,
				MaxAttempts:     3,
			})
			if err != nil {
				t.Fatalf("create IAM Audit dispatcher: %v", err)
			}
			err = usecase.DispatchAvailable(context.Background())
			if err != nil || len(repository.completions) != 1 {
				t.Fatalf("dispatch IAM Audit completions=%#v err=%v", repository.completions, err)
			}
			completion := repository.completions[0]
			if completion.Outcome != test.outcome || completion.ErrorCode != test.errorCode ||
				completion.RetryDelay != test.retryDelay || ingestor.events != 1 {
				t.Fatalf("IAM Audit completion=%#v deliveries=%d", completion, ingestor.events)
			}
		})
	}
}

func TestDispatchFencesEveryOutcomeIncludingLast(t *testing.T) {
	first, second := dispatchClaim(1), dispatchClaim(3)
	second.EventID, second.Event.EventID, second.FencingToken = "event-second", "event-second", first.FencingToken+1
	repository := &dispatchRepository{claim: first, next: []Claim{second}}
	ingestor := &dispatchIngestor{err: ErrIngestUnavailable}
	usecase, err := NewUsecase(repository, ingestor, Config{
		WorkerID: "iam-audit-worker", LeaseDuration: 10 * time.Second,
		DeliveryTimeout: 5 * time.Second, InitialBackoff: time.Second, MaxBackoff: 4 * time.Second, MaxAttempts: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := usecase.DispatchAvailable(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := repository.completions
	if ingestor.events != 2 || len(got) != 2 ||
		got[0].EventID != first.EventID || got[0].FencingToken != first.FencingToken || got[0].Outcome != OutcomeRetry ||
		got[1].EventID != second.EventID || got[1].FencingToken != second.FencingToken || got[1].ErrorCode != "audit.delivery.exhausted" {
		t.Fatalf("outcomes not bound to their leases: %#v", got)
	}
}

func TestDispatchKeepsBothBatchesFencedWhenOneFallsBack(t *testing.T) {
	claims := make([]Claim, MaxClaimWindow)
	for i := range claims {
		c := dispatchClaim(1)
		c.EventID = auditv1.EventID(fmt.Sprintf("event-%d", i))
		c.Event.EventID = c.EventID
		c.FencingToken = uint64(i + 1)
		claims[i] = c
	}
	last := claims[len(claims)-1]
	repository := &dispatchRepository{claim: claims[0], next: claims[1:]}
	ingestor := &dispatchIngestor{rejected: last.EventID}
	dispatcher, err := NewUsecase(repository, ingestor, Config{
		WorkerID: "iam-audit-worker", LeaseDuration: 15 * time.Second, DeliveryTimeout: 5 * time.Second,
		InitialBackoff: time.Second, MaxBackoff: 4 * time.Second, MaxAttempts: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.DispatchAvailable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ingestor.batches != 2 || ingestor.events != auditv1.MaxIngestBatch || len(repository.completions) != len(claims) {
		t.Fatalf("batches=%d singles=%d completed=%d", ingestor.batches, ingestor.events, len(repository.completions))
	}
	for i, got := range repository.completions {
		want := OutcomeDelivered
		if got.EventID == last.EventID {
			want = OutcomeDeadLetter
		}
		if got.EventID != claims[i].EventID || got.FencingToken != claims[i].FencingToken || got.Outcome != want {
			t.Fatalf("claim %d received wrong outcome: %#v", i, got)
		}
	}
}

func TestDispatchBatchesOnlyFreshNeighborsAndIsolatesRejections(t *testing.T) {
	for _, test := range []struct {
		name             string
		rejected         auditv1.EventID
		mixed, retry     bool
		batches, singles int
	}{
		{name: "committed together", batches: 1},
		{name: "one conflict", batches: 1, singles: 2, rejected: "event-second"},
		{name: "separate tenant", mixed: true, singles: 2},
		{name: "retry independently", retry: true, singles: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			first, second := dispatchClaim(1), dispatchClaim(1)
			second.EventID, second.Event.EventID, second.FencingToken = "event-second", "event-second", 7
			if test.mixed {
				second.AccountID, second.Event.TenantID = "other", "other"
			}
			if test.retry {
				second.Attempts++
			}
			repository := &dispatchRepository{claim: first, next: []Claim{second}}
			ingestor := &dispatchIngestor{rejected: test.rejected}
			dispatcher, err := NewUsecase(repository, ingestor, Config{
				WorkerID: "iam-audit-worker", LeaseDuration: 15 * time.Second, DeliveryTimeout: 5 * time.Second,
				InitialBackoff: time.Second, MaxBackoff: 4 * time.Second, MaxAttempts: 3,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := dispatcher.DispatchAvailable(context.Background()); err != nil {
				t.Fatal(err)
			}
			got := repository.completions
			if ingestor.batches != test.batches || ingestor.events != test.singles || len(got) != 2 {
				t.Fatalf("batches=%d singles=%d completions=%v", ingestor.batches, ingestor.events, got)
			}
			for k, c := range []Claim{first, second} {
				want := OutcomeDelivered
				if c.EventID == test.rejected {
					want = OutcomeDeadLetter
				}
				if got[k].EventID != c.EventID || got[k].FencingToken != c.FencingToken || got[k].Outcome != want {
					t.Fatalf("wrong individual completion %v", got[k])
				}
			}
		})
	}
}

func TestDispatchLeavesFencingFailuresVisible(t *testing.T) {
	repository := &dispatchRepository{
		claim:       dispatchClaim(1),
		completeErr: ErrStaleLease,
	}
	usecase, err := NewUsecase(repository, &dispatchIngestor{}, Config{
		WorkerID:        "iam-audit-worker",
		LeaseDuration:   10 * time.Second,
		DeliveryTimeout: 5 * time.Second,
		InitialBackoff:  time.Second,
		MaxBackoff:      4 * time.Second,
		MaxAttempts:     3,
	})
	if err != nil {
		t.Fatalf("create IAM Audit dispatcher: %v", err)
	}
	if err := usecase.DispatchAvailable(context.Background()); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("stale IAM Audit completion error=%v", err)
	}
}

func TestDispatchBindsTenantAndInstallationChainsToTheStoredOwner(t *testing.T) {
	platform := dispatchClaim(1)
	platform.InstallationID = "installation-example"
	platform.Event.TenantID = ""
	platform.Event.InstallationID = platform.InstallationID
	platform.Event.Action = auditv1.ActionIAMTenantDisabled
	platform.Event.Actor = auditv1.ActorReference{Type: auditv1.ActorUser, ID: "platform-operator"}
	platform.Event.IAMDecisionID = "decision-disable-tenant"
	platform.Event.Target = auditv1.TargetReference{Kind: auditv1.TargetOrganization, ID: "another-tenant"}
	for _, test := range []struct {
		name  string
		claim Claim
		edit  func(*Claim)
		valid bool
	}{
		{name: "tenant fact", claim: dispatchClaim(1), valid: true},
		{name: "installation lifecycle fact", claim: platform, valid: true},
		{name: "wrong tenant owner", claim: dispatchClaim(1), edit: func(claim *Claim) { claim.AccountID = "another-tenant" }},
		{name: "unsealed installation", claim: platform, edit: func(claim *Claim) { claim.InstallationID = "" }},
		{name: "wrong installation", claim: platform, edit: func(claim *Claim) { claim.InstallationID = "installation-other" }},
		{name: "missing storage owner", claim: platform, edit: func(claim *Claim) { claim.AccountID = "" }},
		{name: "tenant cannot replace installation", claim: platform, edit: func(claim *Claim) { claim.Event.TenantID = "another-tenant"; claim.Event.InstallationID = "" }},
		{name: "mixed chain scopes", claim: platform, edit: func(claim *Claim) { claim.Event.TenantID = "another-tenant" }},
		{name: "wrong action scope", claim: platform, edit: func(claim *Claim) { claim.Event.Action = auditv1.ActionIAMOrganizationCreated }},
		{name: "substituted event", claim: platform, edit: func(claim *Claim) { claim.EventID = "event-other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.edit != nil {
				test.edit(&test.claim)
			}
			repository := &dispatchRepository{claim: test.claim}
			ingestor := &dispatchIngestor{}
			usecase, err := NewUsecase(repository, ingestor, Config{
				WorkerID: "iam-audit-worker", LeaseDuration: 10 * time.Second,
				DeliveryTimeout: 5 * time.Second, InitialBackoff: time.Second,
				MaxBackoff: 4 * time.Second, MaxAttempts: 3,
			})
			if err != nil {
				t.Fatal(err)
			}
			err = usecase.DispatchAvailable(context.Background())
			if test.valid {
				if err != nil || ingestor.events != 1 || len(repository.completions) != 1 {
					t.Fatalf("valid scoped claim: error=%v deliveries=%d", err, ingestor.events)
				}
			} else if err == nil || ingestor.events != 0 || len(repository.completions) != 0 {
				t.Fatalf("invalid scope reached delivery: error=%v deliveries=%d", err, ingestor.events)
			}
		})
	}
}

type dispatchRepository struct {
	claim       Claim
	next        []Claim
	completeErr error
	completions []Completion
}

func (repository *dispatchRepository) CompleteAndClaim(
	_ context.Context, _ string, _ time.Duration, previous []Completion, limit int,
) ([]Claim, error) {
	if len(previous) == 0 {
		repository.next = append([]Claim{repository.claim}, repository.next...)
	} else if repository.completeErr != nil {
		return nil, repository.completeErr
	}
	repository.completions = append(repository.completions, previous...)
	n := min(limit, len(repository.next))
	result := repository.next[:n]
	repository.next = repository.next[n:]
	return result, nil
}

func (repository *dispatchRepository) Snapshot(context.Context) (Snapshot, error) {
	return Snapshot{}, nil
}

type dispatchIngestor struct {
	mu       sync.Mutex
	batches  int
	rejected auditv1.EventID
	err      error
	events   int
}

func (ingestor *dispatchIngestor) IngestBatch(_ context.Context, req auditv1.IngestBatchRequest) error {
	ingestor.mu.Lock()
	defer ingestor.mu.Unlock()
	ingestor.batches++
	if err := auditv1.ValidateIngestBatchRequest(req); err != nil {
		return err
	}
	for _, event := range req.Events {
		if event.EventID == ingestor.rejected {
			return ErrIngestConflict
		}
	}
	return nil
}

func (ingestor *dispatchIngestor) Ingest(_ context.Context, event auditv1.Event) error {
	ingestor.mu.Lock()
	defer ingestor.mu.Unlock()
	ingestor.events++
	if event.EventID == ingestor.rejected {
		return ErrIngestConflict
	}
	return ingestor.err
}

func dispatchClaim(attempts int) Claim {
	now := time.Date(2026, 8, 26, 18, 19, 20, 123000, time.UTC)
	event := auditv1.Event{
		APIVersion: auditv1.APIVersion,
		Kind:       "AuditEvent",
		EventID:    "event-iam-outbox",
		TenantID:   "organization-example",
		Actor:      auditv1.ActorReference{Type: auditv1.ActorSystem, ID: "iam-bootstrap"},
		Action:     auditv1.ActionIAMBootstrapApplied,
		Target:     auditv1.TargetReference{Kind: auditv1.TargetInstallation, ID: "installation-example"},
		Result:     auditv1.ResultSucceeded,
		RequestDigest: "sha256:0123456789abcdef0123456789abcdef" +
			"0123456789abcdef0123456789abcdef",
		RequestID:     "request-iam-outbox",
		CorrelationID: "request-iam-outbox",
		OccurredAt:    now,
	}
	return Claim{
		AccountID: iamv1.AccountID(event.TenantID), EventID: event.EventID, Attempts: attempts,
		FencingToken: uint64(attempts), LeaseExpiresAt: now.Add(10 * time.Second), Event: event,
	}
}
