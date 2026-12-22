package usecase

import (
	"math"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// BundleTerms is provider-only. Measure one complete public unit against
// the original release price. Retries are resource usage, never new units.
type BundleTerms struct {
	Pricing quote.Pricing       `json:"pricing"`
	Tariff  cost.DeliveryTariff `json:"tariff"`
}
type BundleMargin struct {
	CostNano    int64            `json:"costNano"`
	RevenueNano int64            `json:"revenueNano"`
	GrossNano   int64            `json:"grossNano"`
	Assessment  quote.Assessment `json:"assessment"`
}

func (t BundleTerms) Assess(m publication.Manifest, delivered int64, usage map[string]cost.Effort) (BundleMargin, error) {
	var out BundleMargin
	if delivered != m.Bundle || m.PriceMinor <= 0 || m.PriceMinor > math.MaxInt64/10000000 || !t.covers(m) {
		return out, cost.Incomplete
	}
	v, e := t.Tariff.Capacity(usage)
	if e != nil {
		return out, e
	}
	return t.margin(m.PriceMinor, v, delivered)
}
func (t BundleTerms) covers(m publication.Manifest) bool {
	if len(t.Tariff.Running) != len(m.Bindings)+1 || t.Tariff.Running[m.Application].Version == "" {
		return false
	}
	for service := range t.Tariff.Running {
		if service != m.Application && m.Bindings[service] == "" {
			return false
		}
	}
	return true
}
func (t BundleTerms) margin(price, expense, delivered int64) (BundleMargin, error) {
	if price <= 0 || price > math.MaxInt64/10000000 {
		return BundleMargin{}, cost.Overflow
	}
	out := BundleMargin{CostNano: expense}
	out.RevenueNano = price * 10000000
	out.GrossNano = out.RevenueNano - out.CostNano
	var err error
	out.Assessment, err = t.Pricing.AssessVolume(price, out.CostNano, delivered, delivered)
	return out, err
}
