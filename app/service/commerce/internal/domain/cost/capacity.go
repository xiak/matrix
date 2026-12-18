package cost

import (
	"errors"
	"math"
	"slices"
	"time"
)

var Exhausted = errors.New("shared_capacity_exhausted")

// Capacity is a vector of simultaneous reservations. Free units carry no
// allocation weight. Every component must fit, even on a manual selection.
type Capacity struct {
	MaxMembers int              `json:"maxMembers"`
	Limits     map[string]int64 `json:"limits"`
}

type ReservationLoad struct {
	Members int              `json:"members"`
	Used    map[string]int64 `json:"used"`
}

func (c Capacity) Valid() bool {
	if c.MaxMembers < 1 || c.MaxMembers > 64 || len(c.Limits) == 0 || len(c.Limits) > 32 {
		return false
	}
	for k, n := range c.Limits {
		if !id.MatchString(k) || n <= 0 {
			return false
		}
	}
	return true
}

// Reserve returns a new load. Failure never consumes partial capacity.
func (c Capacity) Reserve(load ReservationLoad, requested map[string]int64) (ReservationLoad, error) {
	if !c.Valid() || len(requested) != len(c.Limits) || load.Members < 0 || (load.Members == 0 && len(load.Used) != 0) || (load.Members > 0 && len(load.Used) != len(c.Limits)) {
		return ReservationLoad{}, Invalid
	}
	if load.Members >= c.MaxMembers {
		return ReservationLoad{}, Exhausted
	}
	next := ReservationLoad{Members: load.Members + 1, Used: make(map[string]int64, len(c.Limits))}
	for key, limit := range c.Limits {
		n, used := requested[key], load.Used[key]
		if n <= 0 || used < 0 || (load.Members > 0 && used == 0) {
			return ReservationLoad{}, Invalid
		}
		if n > limit-used {
			return ReservationLoad{}, Exhausted
		}
		next.Used[key] = used + n
	}
	return next, nil
}

// Calibration is evidence for forecasting only. Only the time and the
// resulting forecast are visible to the adviser. Raw samples stay internal.
type Calibration struct {
	Prior       map[string]Reservation `json:"prior,omitempty"`
	From        time.Time              `json:"from"`
	Until       time.Time              `json:"until"`
	Basis       string                 `json:"basis"`
	Observation Observation            `json:"observation"`
	MilliCPU    map[string]int64       `json:"milliCpu"`
}

// Calibrate learns the whole stack at one reservation mix, not the cost
// charged to an individual subscriber. Keep the approved storage allowance
// and the fixed instance rates. Round CPU up after adding the safety margin.
func (m Margin) Calibrate(headroomBPS int64) (map[string]int64, error) {
	dt := m.Until.Sub(m.From)
	if headroomBPS < 0 || headroomBPS > 10000 || dt < 5*time.Minute || dt > 24*time.Hour || dt%time.Second != 0 {
		return nil, Invalid
	}
	// CPU nanoseconds / elapsed microseconds = average millicores.
	den := dt.Microseconds() * 10000
	out := map[string]int64{}
	for _, line := range m.Charges {
		if line.Unit != "cpu-nanosecond" {
			continue
		}
		if !id.MatchString(line.Service) || out[line.Service] != 0 || line.Quantity < 0 || line.Quantity > math.MaxInt64/(10000+headroomBPS) {
			return nil, Invalid
		}
		n := line.Quantity * (10000 + headroomBPS)
		out[line.Service] = max(1, 1+(n-1)/den)
	}
	if len(out) == 0 {
		return nil, Incomplete
	}
	return out, nil
}

func (c *Calibration) Apply(base map[string]Reservation, basis string, now time.Time) (map[string]Reservation, bool) {
	if c == nil || basis == "" || c.Basis != basis || now.Before(c.Until) || !now.Before(c.Until.Add(24*time.Hour)) || len(base) == 0 || len(c.MilliCPU) != len(base) {
		return base, false
	}
	next := make(map[string]Reservation, len(base))
	for k, r := range base {
		n := c.MilliCPU[k]
		if n <= 0 || r.MilliCPU <= 0 {
			return base, false
		}
		r.MilliCPU = n
		next[k] = r
	}
	return next, true
}

// Mix is order independent, but intentionally preserves repeated profiles.
func Mix(profiles []string) []string {
	v := slices.Clone(profiles)
	slices.Sort(v)
	return v
}
