package quote

import (
	"math"
	"math/big"
)

const (
	nanoPerFen = 10000000
	hourMS     = 3600000
)

// CapacityPricing is opt-in. A minimum is a creditable spend commitment,
// not a second fee added to the charge for holding a reservation.
type CapacityPricing struct {
	MinimumHourlyMinor int64 `json:"minimumHourlyMinor"`
	PoolHourlyMinor    int64 `json:"poolHourlyMinor"`
}

// ReservationRate is the part of a locked rate card visible to one holder.
// Paused and rollback reservations owe only their capacity charge.
type ReservationRate struct {
	CapacityHourlyNano int64 `json:"capacityHourlyNano"`
	MinimumHourlyMinor int64 `json:"minimumHourlyMinor"`
	VariableMinor      int64 `json:"variableMinor"`
}

type ReservationCharge struct {
	ReservedMS        int64 `json:"reservedMs"`
	UsageNano         int64 `json:"usageNano"`
	VariableNano      int64 `json:"variableNano"`
	CapacityNano      int64 `json:"capacityNano"`
	MinimumNano       int64 `json:"minimumNano"`
	CapacityTopUpNano int64 `json:"capacityTopUpNano"`
	MinimumTopUpNano  int64 `json:"minimumTopUpNano"`
}

func (c CapacityPricing) Valid() bool {
	return c.MinimumHourlyMinor > 0 && c.PoolHourlyMinor > 0 && c.MinimumHourlyMinor <= math.MaxInt64/nanoPerFen/24 && c.PoolHourlyMinor <= math.MaxInt64/nanoPerFen/24
}

// Lock computes a pool rate sufficient for forecast fixed costs and a
// separate price for the variable part of one bundle per active member.
// No prices are derived from the subsequent receipt.
func (c CapacityPricing) Lock(p Pricing, fixedNano, variableNano, plannedMS, active int64) (hourlyNano, variableMinor int64, err error) {
	if !p.valid() || !c.Valid() || plannedMS <= 0 || fixedNano < 0 || variableNano < 0 || active < 0 || active == 0 && variableNano != 0 {
		return 0, 0, Invalid
	}
	p.MinimumMinor = 0 // the catalogue minimum applies to the blended bundle only
	rate, e := p.floor(new(big.Int).Mul(big.NewInt(fixedNano), big.NewInt(hourMS)), new(big.Int).Mul(big.NewInt(plannedMS), big.NewInt(nanoPerFen)))
	if e != nil || rate > math.MaxInt64/nanoPerFen/24 {
		return 0, 0, Overflow
	}
	if active > 0 {
		variableMinor, e = p.floor(big.NewInt(variableNano), new(big.Int).Mul(big.NewInt(active), big.NewInt(nanoPerFen)))
		if e != nil || variableMinor > math.MaxInt64/nanoPerFen {
			return 0, 0, Overflow
		}
	}
	return max(rate, c.PoolHourlyMinor) * nanoPerFen, variableMinor, nil
}

// SettleReservation credits the portion of usage that pays for capacity,
// then only tops up the remaining minimum. Actual costs affect alerts only.
func (p Pricing) SettleReservation(rate ReservationRate, price, expenseNano, delivered, bundle, reservedMS int64) (ReservationCharge, int64, Assessment, error) {
	var empty ReservationCharge
	if reservedMS <= 0 || reservedMS > 24*hourMS || rate.CapacityHourlyNano <= 0 || rate.MinimumHourlyMinor < 0 || rate.VariableMinor < 0 || rate.VariableMinor > price ||
		(price == 0) != (rate.MinimumHourlyMinor == 0) {
		return empty, 0, Assessment{}, Invalid
	}
	usage, a, err := p.SettleBundle(price, expenseNano, delivered, bundle)
	if err != nil {
		return empty, 0, Assessment{}, err
	}
	amount := func(rate, scale, count, unit int64) (int64, error) {
		n := new(big.Int).Mul(big.NewInt(rate), big.NewInt(scale))
		return ceiling(n.Mul(n, big.NewInt(count)), big.NewInt(unit))
	}
	capacity, e := amount(rate.CapacityHourlyNano, 1, reservedMS, hourMS)
	if e != nil {
		return empty, 0, Assessment{}, e
	}
	minimum, e := amount(rate.MinimumHourlyMinor, nanoPerFen, reservedMS, hourMS)
	if e != nil {
		return empty, 0, Assessment{}, e
	}
	variable, e := amount(rate.VariableMinor, nanoPerFen, delivered, bundle)
	if e != nil || variable > math.MaxInt64-capacity {
		return empty, 0, Assessment{}, Overflow
	}
	subtotal := max(usage, capacity+variable)
	revenue := max(minimum, subtotal)
	a.BelowTarget = new(big.Int).Mul(big.NewInt(expenseNano), big.NewInt(10000)).Cmp(new(big.Int).Mul(big.NewInt(revenue), big.NewInt(10000-p.TargetBPS))) > 0
	return ReservationCharge{
		ReservedMS: reservedMS, UsageNano: usage, VariableNano: variable, CapacityNano: capacity, MinimumNano: minimum,
		CapacityTopUpNano: subtotal - usage, MinimumTopUpNano: revenue - subtotal,
	}, revenue, a, nil
}
