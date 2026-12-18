package cost

import "time"

// Prediction bounds speculation to one verified standby per demand signal.
type Prediction struct {
	LeadSeconds int64 `json:"leadSeconds"`
	WarmSeconds int64 `json:"warmSeconds"`
	MergeBPS    int64 `json:"mergeBps"`
}

func (p Prediction) Valid() bool {
	return p.LeadSeconds >= 30 && p.LeadSeconds <= 3600 && p.WarmSeconds >= 30 && p.WarmSeconds <= 3600 && p.MergeBPS >= 0 && p.MergeBPS < 10000
}

// Extrapolate one inter-arrival interval. Never borrow demand from a
// released seat, a quote, a migration, or a renewal. Allow a single lead
// interval of lateness so a late worker can still serve a burst.
func (p Prediction) Due(now, previous, last time.Time) bool {
	if !p.Valid() || previous.IsZero() || !previous.Before(last) || now.Before(last) {
		return false
	}
	gap := last.Sub(previous)
	lead := time.Duration(p.LeadSeconds) * time.Second
	return gap <= 2*lead && now.Sub(last) <= lead && gap-now.Sub(last) <= lead
}

// An admission after folding must fit every limit. Leave additional
// headroom in the dimension used to pack and price the pools.
func (p Prediction) CanFold(c Capacity, load ReservationLoad, units map[string]int64, dimension string) bool {
	if !p.Valid() || p.MergeBPS == 0 || load.Members == 0 || c.Limits[dimension] <= 0 {
		return false
	}
	full, err := c.Reserve(load, units)
	limit := c.Limits[dimension]
	return err == nil && full.Used[dimension] <= limit/10000*p.MergeBPS+limit%10000*p.MergeBPS/10000
}
