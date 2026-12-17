package usecase

import (
	"context"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type IdentityLinks struct {
	Space string
	Store interface {
		Active(context.Context) (domain.Subscription, error)
	}
	Trusted map[string]Identity
}

func (l IdentityLinks) Authorize(ctx context.Context, token string, permission domain.Permission) (domain.Principal, error) {
	s, err := l.Store.Active(ctx)
	if err != nil || s.Space != l.Space || s.Association == "" || l.Trusted[s.Identity] == nil {
		return domain.Principal{}, domain.Denied
	}
	// Only the selected issuer ever sees this credential. There is no
	// fallback to a prior issuer if the active one rejects it or is down.
	principal, err := l.Trusted[s.Identity].Authorize(ctx, token, permission)
	if err != nil || principal.Enterprise != l.Space {
		return domain.Principal{}, domain.Denied
	}
	if current, err := l.Store.Active(ctx); err != nil || current != s {
		return domain.Principal{}, domain.Denied
	}
	principal.Binding = s.Association
	return principal, nil
}

type MappingStore interface {
	RecoverMapping(context.Context, domain.Mapping) (domain.Subscription, error)
	Relink(context.Context, domain.Mapping, domain.Principal, domain.Principal) (domain.Subscription, error)
}

func (l IdentityLinks) Switch(ctx context.Context, store MappingStore, m domain.Mapping, previousToken, targetToken string) (domain.Subscription, error) {
	s, err := l.Store.Active(ctx)
	if m.Space != l.Space || m.Prior == m.Target {
		return s, domain.Denied
	}
	if err != nil {
		return store.RecoverMapping(ctx, m)
	}
	if s.Space != l.Space {
		return s, domain.Denied
	}
	if s.LastAction == "bind" && s.LastRequest == m.Digest() {
		return s, nil
	}
	if m.Prior != s.Identity || s.Generation != m.Expected {
		return s, domain.Conflict
	}
	if l.Trusted[m.Prior] == nil || l.Trusted[m.Target] == nil || previousToken == targetToken {
		return s, domain.Denied
	}
	before, err := l.Trusted[m.Prior].Authorize(ctx, previousToken, domain.LinkIdentity)
	if err != nil {
		return s, domain.Denied
	}
	after, err := l.Trusted[m.Target].Authorize(ctx, targetToken, domain.LinkIdentity)
	if err != nil {
		return s, domain.Denied
	}
	return store.Relink(ctx, m, before, after)
}
