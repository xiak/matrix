package usecase

import (
	"context"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"testing"
)

type bindingFixture struct {
	subscription domain.Subscription
}

func (f *bindingFixture) Active(context.Context) (domain.Subscription, error) {
	return f.subscription, nil
}
func (f *bindingFixture) RecoverMapping(_ context.Context, _ domain.Mapping) (domain.Subscription, error) {
	return domain.Subscription{}, domain.Denied
}
func (f *bindingFixture) Relink(_ context.Context, m domain.Mapping, before, after domain.Principal) (domain.Subscription, error) {
	s, err := f.subscription.Relink(m, before, after)
	if err == nil {
		f.subscription = s
	}
	return s, err
}

type authorityFixture struct {
	name    string
	calls   int
	revoked bool
}

func (a *authorityFixture) Authorize(_ context.Context, token string, permission domain.Permission) (domain.Principal, error) {
	a.calls++
	if a.revoked || token != a.name {
		return domain.Principal{}, domain.Denied
	}
	return domain.Principal{Issuer: a.name, Binding: a.name, Subject: "owner", Enterprise: "beta"}, nil
}

func TestSwitchRequiresBothAuthorizationsAndFencesPriorApprovals(t *testing.T) {
	f := &bindingFixture{subscription: domain.Subscription{State: "active", Generation: 1, Account: "audit", Space: "beta", Identity: "a", Association: "original", Terms: domain.Plan{Revision: "pilot", EventsPerDay: 1, MaxEventBytes: 256, MaxPending: 1, RetentionDays: 1, ConcurrentQueries: 1, MaxExport: 1, EventsPerSecond: 1}}}
	a, b := &authorityFixture{name: "a"}, &authorityFixture{name: "b"}
	links := IdentityLinks{Space: "beta", Store: f, Trusted: map[string]Identity{"a": a, "b": b}}
	ctx := t.Context()
	m := domain.Mapping{Expected: 1, Reference: "approval", Prior: "a", Target: "b", Space: "beta"}
	for _, denied := range []*authorityFixture{a, b} {
		denied.revoked = true
		if _, err := links.Switch(ctx, f, m, "a", "b"); err != domain.Denied || f.subscription.Generation != 1 {
			t.Fatal("one-sided approval", err)
		}
		denied.revoked = false
	}
	result, err := links.Switch(ctx, f, m, "a", "b")
	if err != nil || result.Generation != 2 {
		t.Fatal("link", err)
	}
	oldCalls := a.calls
	b.revoked = true
	if _, err := links.Authorize(ctx, "a", domain.InspectEvidence); err != domain.Denied || a.calls != oldCalls {
		t.Fatal("fallback")
	}
	if next, err := links.Switch(ctx, f, m, "a", "b"); err != nil || next != result {
		t.Fatal("retry")
	}
	b.revoked = false
	if _, err := links.Switch(ctx, f, domain.Mapping{Space: "beta", Expected: 2, Reference: "return", Prior: "b", Target: "a"}, "b", "a"); err != nil {
		t.Fatal(err)
	}
	who, err := links.Authorize(ctx, "a", domain.InspectEvidence)
	if err != nil || who.Binding == "original" {
		t.Fatal("prior authorization revived")
	}
	if f.subscription.AllowsExport(domain.Principal{Enterprise: "beta", Binding: "original"}, 1) || !f.subscription.AllowsExport(who, 1) {
		t.Fatal("old export survived switch")
	}
	if _, err := links.Switch(ctx, f, m, "a", "b"); err != domain.Conflict {
		t.Fatal("stale approval")
	}
}
