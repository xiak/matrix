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

// Elastic pools are registered parked. Only an empty, cooling pool can
// start a shutdown. Stopping is a fence, even after a worker restart.
type Phase string

const (
	Warming     Phase = "warming"
	Warm        Phase = "warm"
	Ready       Phase = "ready"
	Starting    Phase = "starting"
	Cooling     Phase = "cooling"
	Stopping    Phase = "stopping"
	Parked      Phase = "parked"
	Restoring   Phase = "restoring"
	Maintenance Phase = "maintenance"
)

func (p Phase) Admit() (Phase, error) {
	switch p {
	case Ready, Cooling, Warm:
		return Ready, nil
	case Parked, Starting, Warming:
		return Starting, nil
	default:
		return p, Exhausted
	}
}

func (p Phase) Empty() (Phase, error) {
	switch p {
	case Ready:
		return Cooling, nil
	case Starting:
		return Stopping, nil
	default:
		return p, Conflict
	}
}

// PrepareMaintenance lets the provider verify retained evidence and
// revoke dependent service credentials before a separately authorized
// retirement. Neither restoring nor maintenance accepts reservations.
func (p Phase) PrepareMaintenance(members int, action string) (Phase, error) {
	if members != 0 {
		return p, Conflict
	}
	switch {
	case p == Parked && action == "enter":
		return Restoring, nil
	case (p == Maintenance || p == Restoring) && action == "leave":
		return Stopping, nil
	default:
		return p, Conflict
	}
}

// Next separates the decision to fence admissions from the side effect.
// It is safe to repeat the same physical operation until it is observed.
func (p Phase) Next(members int, idle, grace time.Duration) (next Phase, operate bool, err error) {
	switch {
	case p == Warming && members == 0:
		return Warm, true, nil
	case p == Warm && members == 0 && grace > 0:
		if idle >= grace {
			return Stopping, false, nil
		}
		return p, false, nil
	case p == Restoring && members == 0:
		return Maintenance, true, nil
	case p == Maintenance && members == 0:
		return p, false, nil
	case p == Starting && members > 0:
		return Ready, true, nil
	case p == Cooling && members == 0 && grace > 0:
		if idle >= grace {
			return Stopping, false, nil
		}
		return p, false, nil
	case p == Stopping && members == 0:
		return Parked, true, nil
	case p == Parked && members == 0, p == Ready && members > 0:
		return p, false, nil
	default:
		return p, false, Conflict
	}
}

type Slot struct {
	Phase Phase
	Load  ReservationLoad
}

// Place packs equal-sized pools by committed quota. Keep enough room in
// other pools for larger requests. Ties follow approved order, primary first.
func (c Capacity) Place(slots []Slot, requested map[string]int64, dimension string) (int, ReservationLoad, error) {
	if c.Limits[dimension] <= 0 {
		return -1, ReservationLoad{}, Invalid
	}
	best, rank := -1, 0
	var load ReservationLoad
	for i, s := range slots {
		priority := 0
		switch s.Phase {
		case Ready:
			priority = 4
		case Cooling, Warm:
			priority = 3
		case Starting, Warming:
			priority = 2
		case Parked:
			priority = 1
		default:
			continue
		}
		next, err := c.Reserve(s.Load, requested)
		if err == Exhausted {
			continue
		}
		if err != nil {
			return -1, ReservationLoad{}, err
		}
		if priority > rank || priority == rank && next.Used[dimension] > load.Used[dimension] {
			best, rank, load = i, priority, next
		}
	}
	if best < 0 {
		return -1, load, Exhausted
	}
	return best, load, nil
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

// Pack reconstructs a bounded set of equal pools from committed reservations.
// Largest reservations go first. Binding order breaks ties independently of
// registry map order. Moving an assignment never moves its durable journal.
func (c Capacity) Pack(limit int, reservations map[string]int64, dimension string) (map[string]int, []ReservationLoad, error) {
	if !c.Valid() || len(c.Limits) != 1 || c.Limits[dimension] <= 0 || limit < 1 || limit > 64 || len(reservations) > 64 {
		return nil, nil, Invalid
	}
	ids := make([]string, 0, len(reservations))
	for k, n := range reservations {
		if !id.MatchString(k) || n < 1 {
			return nil, nil, Invalid
		}
		ids = append(ids, k)
	}
	slices.Sort(ids)
	slices.SortStableFunc(ids, func(a, b string) int {
		if reservations[a] > reservations[b] {
			return -1
		}
		if reservations[a] < reservations[b] {
			return 1
		}
		return 0
	})
	slots := make([]Slot, limit)
	for i := range slots {
		slots[i].Phase = Parked
	}
	out := make(map[string]int, len(ids))
	var loads []ReservationLoad
	for _, id := range ids {
		i, v, e := c.Place(slots, map[string]int64{dimension: reservations[id]}, dimension)
		if e != nil {
			return nil, nil, e
		}
		slots[i] = Slot{Phase: Ready, Load: v}
		if i == len(loads) {
			loads = append(loads, v)
		} else {
			loads[i] = v
		}
		out[id] = i + 1
	}
	return out, loads, nil
}
