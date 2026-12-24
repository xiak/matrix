package archive

import (
	"context"
	"time"
)

// Timing has no customer identifiers, SQL, payloads, key material or error
// strings. An attempt is scoped to one signer or publisher, never a tenant
// label. Durations use elapsed time, independently of wall clock correction.
type Timing struct {
	Role      string           `json:"role"`
	Started   time.Time        `json:"started"`
	ElapsedUS int64            `json:"elapsed_us"`
	Success   bool             `json:"success"`
	Stages    map[string]int64 `json:"stages_us"`
}

type sinkKey struct{}
type attemptKey struct{}

// WithTimings installs an optional process-local, nonblocking sink.
func WithTimings(ctx context.Context, report func(Timing)) context.Context {
	return context.WithValue(ctx, sinkKey{}, report)
}

func beginAttempt(ctx context.Context, role string) (context.Context, func(bool)) {
	report, _ := ctx.Value(sinkKey{}).(func(Timing))
	if report == nil {
		return ctx, func(bool) {}
	}
	start := time.Now()
	t := &Timing{Role: role, Started: start.UTC(), Stages: make(map[string]int64)}
	return context.WithValue(ctx, attemptKey{}, t), func(success bool) {
		t.ElapsedUS = time.Since(start).Microseconds()
		t.Success = success
		report(*t)
	}
}

// Timers surround sequential phases. Parallel site operations are measured
// at their join, never by summing individual host durations.
type Phase uint8

const (
	Claim Phase = iota
	ClaimCommit
	ReadRecords
	Pack
	SaveIntent
	WaitPublication
	DiscoverVersion
	ProveVersion
	VerifyBatch
	SaveCheckpoint
	PlaceCopies
	NotifySigner
	NotifyPublisher
)

var phaseNames = [...]string{"claim", "claim_commit", "records", "pack", "intent", "publication_wait", "discovery", "proof", "verification", "checkpoint", "place", "notify", "notify_publisher"}

func Track(ctx context.Context, stage Phase) func() {
	t, _ := ctx.Value(attemptKey{}).(*Timing)
	if t == nil || int(stage) >= len(phaseNames) {
		return func() {}
	}
	start := time.Now()
	return func() { t.Stages[phaseNames[stage]] += time.Since(start).Microseconds() }
}
