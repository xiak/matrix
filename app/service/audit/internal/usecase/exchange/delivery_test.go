package exchange

import (
	"context"
	"testing"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
)

// A second local implementation of the same approved handoff needs no
// conditional branch in domain, HTTP, persistence or the console.
type alternateRelay struct{ name string }

func (r *alternateRelay) Transfer(_ context.Context, _ domain.Principal, _ auditv1.ExchangeRequest, p Parcel, receive func([]byte) error) error {
	return receive(p.Content)
}
func (*alternateRelay) Close() {}

func TestCatalogPinDoesNotDowngradeOrSilentlyChangeProfile(t *testing.T) {
	first, second := &alternateRelay{"a"}, &alternateRelay{"b"}
	a := Bind("site", 4, "same-destination", first)
	s := Service{Routes: []Route{Bind("onsite", 1, "transaction", nil), a, Bind("backup", 6, "approved-alternate", second)}}
	catalog := s.catalog()
	if len(catalog) != 3 || catalog[0].Durable || !catalog[1].Durable || !catalog[2].Durable {
		t.Fatal("bad catalog")
	}
	for i, want := range []Handoff{nil, first, second} {
		if got, err := s.resolve(catalog[i]); err != nil || got != want {
			t.Fatal("wrong handoff", i, err)
		}
	}
	s.Routes[1] = Bind("site", 4, "same-destination", second)
	if got, err := s.resolve(catalog[1]); err != nil || got != second {
		t.Fatal("equivalent approved profile", err)
	}
	for _, r := range []Route{Bind("site", 4, "same-destination", nil), Bind("site", 5, "same-destination", second), Bind("site", 4, "expanded", second)} {
		s.Routes[1] = r
		if _, err := s.resolve(catalog[1]); err != domain.ErrConflict {
			t.Fatal("stale approval reused")
		}
	}
	s.Routes = append(s.Routes, a)
	if len(s.catalog()) != 0 {
		t.Fatal("ambiguous route name")
	}
}
