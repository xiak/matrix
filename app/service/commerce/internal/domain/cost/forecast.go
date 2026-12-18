package cost

import (
	"math"
	"slices"
	"time"
)

// Reservation is an approved simulation per running instance. No forecast
// can be appended to the observed usage ledger.
type Reservation struct {
	MilliCPU  int64 `json:"milliCpu"`
	BaseBytes int64 `json:"baseBytes"`
}
type Projection struct {
	Service  string `json:"service"`
	Unit     string `json:"unit"`
	Version  string `json:"version"`
	Quantity int64  `json:"quantity"`
	Nano     int64  `json:"nano"`
}
type Forecast struct {
	StandbyNano      int64        `json:"standbyNano,omitempty"`
	PricingBasisNano int64        `json:"pricingBasisNano,omitempty"`
	PoolNano         int64        `json:"poolNano,omitempty"`
	Weight           int64        `json:"weight,omitempty"`
	Capacity         int64        `json:"capacity,omitempty"`
	Items            []Projection `json:"items"`
	TotalNano        int64        `json:"totalNano"`
}

func (s Scope) Forecast(b Book, assumptions map[string]Reservation, volume int64, storage int64, now time.Time) (Forecast, error) {
	var result Forecast
	start, err := time.Parse("2006-01", b.Period)
	if err != nil || !s.Valid(b) || b.Period != now.UTC().Format("2006-01") || volume < 1 || storage < 0 {
		return Forecast{}, Invalid
	}
	ms := start.AddDate(0, 1, 0).Sub(start).Milliseconds()
	for _, r := range s.Resources {
		a, ok := assumptions[r.Service]
		if !ok || a.MilliCPU <= 0 || a.BaseBytes < 0 || r.Storage == "" && a.BaseBytes > 0 {
			return Forecast{}, Invalid
		}
		for _, key := range r.Keys() {
			m := b.Meters[key]
			if m.Rate == nil || m.Rate.Version == "" {
				return Forecast{}, Invalid
			}
			n := ms
			switch key {
			case r.CPU:
				if a.MilliCPU > math.MaxInt64/(ms*1000)/volume {
					return Forecast{}, Overflow
				}
				n = ms * 1000 * a.MilliCPU * volume
			case r.Storage:
				if a.BaseBytes > math.MaxInt64/ms-storage {
					return Forecast{}, Overflow
				}
				n = ms * (a.BaseBytes + storage)
			}
			price, err := m.Rate.Nano(n)
			if err != nil || price > math.MaxInt64-result.TotalNano {
				return Forecast{}, Overflow
			}
			result.Items = append(result.Items, Projection{r.Service, m.Unit, m.Rate.Version, n, price})
			result.TotalNano += price
		}
	}
	return result, nil
}

// ProtectPrice uses two observations to confirm a fall, never to delay a
// rise. Keep this commercial allowance separate from the cost estimate.
func (f Forecast) ProtectPrice(prior Forecast) (Forecast, error) {
	if f.TotalNano <= 0 || prior.TotalNano <= 0 || f.Capacity != prior.Capacity || f.Weight != prior.Weight {
		return Forecast{}, Invalid
	}
	f.PricingBasisNano = f.TotalNano
	if prior.TotalNano > f.TotalNano {
		f.PricingBasisNano = prior.TotalNano - (prior.TotalNano-f.TotalNano)/2
	}
	return f, nil
}

// Portion assigns the customer's reservation in a reviewed pool scenario.
// Actual billing still uses confirmed purchases and Margin.Allocate.
func (f Forecast) Portion(weight, capacity int64) (Forecast, error) {
	if weight < 1 || weight > capacity || f.Capacity != 0 || f.TotalNano <= 0 {
		return Forecast{}, Invalid
	}
	out := Forecast{Items: slices.Clone(f.Items), PoolNano: f.TotalNano, Weight: weight, Capacity: capacity}
	weights := map[string]int64{"selected": weight}
	if weight < capacity {
		weights["rest"] = capacity - weight
	}
	remaining := f.TotalNano
	for i, row := range f.Items {
		if row.Nano < 0 || row.Nano > remaining || row.Quantity < 0 {
			return Forecast{}, Invalid
		}
		remaining -= row.Nano
		out.Items[i].Nano = split(row.Nano, weights)["selected"]
		out.Items[i].Quantity = split(row.Quantity, weights)["selected"]
		out.TotalNano += out.Items[i].Nano
	}
	if remaining != 0 {
		return Forecast{}, Invalid
	}
	return out, nil
}

// IncludeStandby adds an allowance only to the internal sales estimate.
// The provider, not an absent subscriber, owns actual idle ledger costs.
func (f Forecast) IncludeStandby(standby Forecast, occupied int64) (Forecast, error) {
	share, err := standby.Portion(f.Weight, occupied)
	if err != nil {
		return Forecast{}, err
	}
	if share.TotalNano > math.MaxInt64-max(f.TotalNano, f.PricingBasisNano) {
		return Forecast{}, Overflow
	}
	f.TotalNano += share.TotalNano
	f.StandbyNano += share.TotalNano
	if f.PricingBasisNano > 0 {
		f.PricingBasisNano += share.TotalNano
	}
	f.Items = append(f.Items, share.Items...)
	return f, nil
}
