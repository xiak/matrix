package usecase

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// The operator pins the customer, quotation and dedicated resource bill.
// Neither the reader nor the sampling agent can choose the selling price.
type Study struct {
	Buyer string     `json:"buyer"`
	Quote string     `json:"quote"`
	Scope cost.Scope `json:"scope"`
}

// Same configuration may be quoted to multiple buyers. Rebinding a
// study in a later policy must never relabel an earlier cost window.
func (d Study) key(id string, r Record) string {
	raw, _ := json.Marshal([]any{id, d, r.Trial.Issued.UTC(), r.Confirmed.UTC()})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s Service) confirmed(ctx context.Context, study Study) (Record, error) {
	r, err := s.DB.Lookup(ctx, study.Buyer, study.Quote)
	if err != nil {
		return Record{}, err
	}
	if r.Confirmed == nil || r.Trial.Basis.Product != study.Scope.Product || r.Trial.Basis.Currency != s.Policy.Book.Currency ||
		r.Trial.Result.TotalMinor == nil || r.Trial.Buyer != study.Buyer || r.Trial.ID != study.Quote {
		return Record{}, quote.Stale
	}
	return r, nil
}

func (s Service) Observe(ctx context.Context, g Grant, id string, o cost.Observation) error {
	study, ok := s.Policy.Studies[id]
	if !ok {
		return Denied
	}
	for _, r := range study.Scope.Resources {
		for _, k := range r.Keys() {
			if !slices.Contains(g.Collect, k) {
				return Denied
			}
		}
	}
	r, err := s.confirmed(ctx, study)
	if err != nil {
		return err
	}
	now := s.Now()
	if o.Start.Before(*r.Confirmed) {
		return quote.Stale
	}
	offer, err := s.Policy.product(study.Scope.Product)
	if err != nil {
		return err
	}
	if err = r.Trial.Verify(offer, study.Buyer, o.Revision, now); err != nil {
		return err
	}
	facts, err := study.Scope.Facts(s.Policy.Book, study.key(id, r), o, now)
	if err != nil {
		return err
	}
	return s.DB.Append(ctx, s.Policy.Book, facts, g.Principal)
}

func (s Service) Margin(ctx context.Context, g Grant, id string) (cost.Margin, error) {
	study, ok := s.Policy.Studies[id]
	if !ok || !g.Finance {
		return cost.Margin{}, Denied
	}
	r, err := s.confirmed(ctx, study)
	if err != nil {
		return cost.Margin{}, err
	}
	facts, err := s.DB.Facts(ctx, s.Policy.Book)
	if err != nil {
		return cost.Margin{}, err
	}
	m, err := study.Scope.Margin(s.Policy.Book, study.key(id, r), r.Trial.Result.Fingerprint, *r.Trial.Result.TotalMinor, facts, s.Now())
	if err == nil && (m.From.Before(*r.Confirmed) || m.Until.After(r.Trial.Expires)) {
		return cost.Margin{}, quote.Stale
	}
	if err != nil {
		return cost.Margin{}, err
	}
	m.Study = id
	return m, nil
}
