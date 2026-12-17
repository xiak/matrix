package usecase

import (
	"context"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type Subscriptions interface {
	Apply(context.Context, domain.Change, func() time.Time) (domain.Subscription, error)
	Disposition(context.Context, domain.Subscription) (domain.Subscription, error)
}

// An irreversible disposition is always preceded by a durable stop fence.
// A retry after any partial failure must use the original approved request.
func ChangeSubscription(ctx context.Context, store Subscriptions, c domain.Change, now func() time.Time, eraseIndex func(context.Context, string) error) (domain.Subscription, error) {
	s, err := store.Apply(ctx, c, now)
	if err != nil || c.Action != "purge" {
		return s, err
	}
	if s.Index != "" {
		if eraseIndex == nil {
			return s, domain.Denied
		}
		if err := eraseIndex(ctx, s.Index); err != nil {
			return s, err
		}
	}
	return store.Disposition(ctx, s)
}
