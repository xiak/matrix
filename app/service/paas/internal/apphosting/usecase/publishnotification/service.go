// Package publishnotification forwards committed Deployment facts. It has
// no access to recipients, subscriptions, user credentials or mail content.
package publishnotification

import (
	"context"
	"time"
)

type Event struct {
	ID, Deployment, Fact, Lease string
	Occurred                    time.Time
}
type Outcome string

const (
	Delivered Outcome = "DELIVERED"
	Retry     Outcome = "PENDING"
	Rejected  Outcome = "REJECTED"
)

type Outbox interface {
	Claim(context.Context, string) (Event, bool, error)
	Finish(context.Context, string, Event, Outcome) error
}
type Receiver interface {
	Send(context.Context, string, Event) Outcome
}

// The network call is outside the claim transaction. Cancellation leaves
// the lease recoverable. A lost acknowledgement replays the same event.
func ProcessNext(ctx context.Context, tenant string, outbox Outbox, receiver Receiver) (bool, error) {
	e, found, err := outbox.Claim(ctx, tenant)
	if err != nil || !found {
		return false, err
	}
	outcome := receiver.Send(ctx, tenant, e)
	if err := ctx.Err(); err != nil {
		return true, err
	}
	return true, outbox.Finish(ctx, tenant, e, outcome)
}
