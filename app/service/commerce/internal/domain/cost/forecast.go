package cost

import (
	"math"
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
	Items     []Projection `json:"items"`
	TotalNano int64        `json:"totalNano"`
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
