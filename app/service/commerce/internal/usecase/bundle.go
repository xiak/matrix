package usecase

import (
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"math"
)

// BundleTerms is provider-only. Measure one complete public unit against
// the original release price. Retries are resource usage, never new units.
type BundleTerms struct {
	Pricing quote.Pricing        `json:"pricing"`
	CPU     cost.Rate            `json:"cpu"`
	Running map[string]cost.Rate `json:"running"`
}
type BundleMargin struct {
	CostNano    int64            `json:"costNano"`
	RevenueNano int64            `json:"revenueNano"`
	GrossNano   int64            `json:"grossNano"`
	Assessment  quote.Assessment `json:"assessment"`
}

func (t BundleTerms) Assess(m publication.Manifest, delivered int64, usage map[string]cost.Effort) (BundleMargin, error) {
	var out BundleMargin
	if delivered != m.Bundle || m.PriceMinor <= 0 || m.PriceMinor > math.MaxInt64/10000000 || len(usage) != len(m.Bindings)+1 || len(usage) != len(t.Running) || t.CPU.Version == "" {
		return out, cost.Incomplete
	}
	for service, u := range usage {
		rate := t.Running[service]
		if (service != m.Application && m.Bindings[service] == "") || rate.Version != t.CPU.Version || u.Running <= 0 || u.CPU < 0 || u.Storage != 0 {
			return BundleMargin{}, cost.Incomplete
		}
		cpu, e := t.CPU.Nano(u.CPU)
		if e != nil {
			return BundleMargin{}, e
		}
		running, e := rate.Nano(u.Running)
		if e != nil {
			return BundleMargin{}, e
		}
		if cpu > math.MaxInt64-running || out.CostNano > math.MaxInt64-running-cpu {
			return BundleMargin{}, cost.Overflow
		}
		out.CostNano += cpu + running
	}
	out.RevenueNano = m.PriceMinor * 10000000
	out.GrossNano = out.RevenueNano - out.CostNano
	var err error
	out.Assessment, err = t.Pricing.AssessVolume(m.PriceMinor, out.CostNano, delivered, m.Bundle)
	return out, err
}
