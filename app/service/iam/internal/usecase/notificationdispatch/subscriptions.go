package notificationdispatch

import (
	"context"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

type SubscriptionClaim struct {
	Account string
	Attempt int
	Message authority.SubscriptionMail
}

type SubscriptionSubmitter interface {
	SubmitSubscription(context.Context, authority.SubscriptionMail) (authority.MailSubmission, error)
}

// DispatchSubscriptionOnce uses the same custody check as security mail but
// a separate queue, capacity and template repertoire. Never retry ambiguities.
func (service *Dispatcher) DispatchSubscriptionOnce(ctx context.Context, submitter SubscriptionSubmitter) (Result, error) {
	if service == nil || ctx == nil || submitter == nil {
		return Result{}, ErrUnavailable
	}
	var claim SubscriptionClaim
	var claimed bool
	deadline := time.Now().Add(40 * time.Second)
	err := service.repository.WithinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		if err := service.check(ctx, tx); err != nil {
			return err
		}
		var err error
		claim, claimed, err = tx.ClaimSubscription(ctx)
		return err
	})
	if err != nil || !claimed {
		return Result{}, err
	}
	if iamv1.ValidateID("accountId", claim.Account) != nil || claim.Attempt < 1 || claim.Attempt > 5 || !claim.Message.Valid() {
		return Result{Claimed: true}, ErrUnavailable
	}
	send, cancel := context.WithDeadline(ctx, deadline)
	observation, err := submitter.SubmitSubscription(send, claim.Message)
	cancel()
	if err != nil || observation.Validate() != nil {
		return Result{Claimed: true}, ErrUnavailable
	}
	err = service.repository.WithinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		return tx.CompleteSubscription(ctx, claim, observation.State)
	})
	return Result{Claimed: true, Observation: observation}, err
}
