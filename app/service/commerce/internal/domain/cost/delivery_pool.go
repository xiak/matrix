package cost

import "math"

// A subscription owns its channel handoffs and network usage. Reservations
// also carry fixed costs when a tenant sends no traffic or is paused.
type DeliveryLoad struct {
	Reserved  int64 `json:"reserved"`
	Attempts  int64 `json:"attempts"`
	Delivered int64 `json:"delivered"`
	Accepted  int64 `json:"accepted"`
	SentBytes int64 `json:"sentBytes"`
}

// AllocateDelivery rounds each pool cost once. Largest remainders assign
// fractional nanoyuan deterministically, including the last unit.
func (t DeliveryTariff) AllocateDelivery(channel string, u DeliveryUsage, members map[string]DeliveryLoad) (DeliveryExpense, map[string]DeliveryExpense, error) {
	var zero DeliveryExpense
	if len(members) == 0 || len(members) > 64 {
		return zero, nil, Invalid
	}
	reserved, work, handoffs, traffic := map[string]int64{}, map[string]int64{}, map[string]int64{}, map[string]int64{}
	left := u
	var totalReserved int64
	for k, v := range members {
		if !id.MatchString(k) || v.Reserved <= 0 || v.Reserved > math.MaxInt64-totalReserved || v.Delivered < 0 || v.Attempts < v.Delivered || v.SentBytes < 0 || v.Accepted < 0 || v.Attempts > left.Attempts || v.Delivered > left.Delivered || v.Accepted > left.Accepted || v.SentBytes > left.SentBytes {
			return zero, nil, Conflict
		}
		if channel == "inbox" {
			if v.SentBytes != 0 || v.Accepted != 0 || v.Delivered != v.Attempts {
				return zero, nil, Conflict
			}
		} else if v.Accepted != v.Delivered || v.Delivered > 0 && v.SentBytes == 0 {
			return zero, nil, Incomplete
		}
		left.Attempts -= v.Attempts
		left.Delivered -= v.Delivered
		left.Accepted -= v.Accepted
		left.SentBytes -= v.SentBytes
		reserved[k] = v.Reserved
		totalReserved += v.Reserved
		if v.Attempts > 0 {
			work[k] = v.Attempts
		}
		if v.Accepted > 0 {
			handoffs[k] = v.Accepted
		}
		if v.SentBytes > 0 {
			traffic[k] = v.SentBytes
		}
	}
	if left.Attempts != 0 || left.Delivered != 0 || left.Accepted != 0 || left.SentBytes != 0 {
		return zero, nil, Incomplete
	}
	pool, e := t.Expense(channel, u)
	if e != nil {
		return zero, nil, e
	}
	var cpu int64
	for _, v := range u.Active {
		n, e := t.CPU.Nano(v.CPU)
		if e != nil {
			return zero, nil, e
		}
		cpu += n
	}
	if channel == "webhook" {
		handoffs = work
	}
	variable := split(cpu, work)
	running := split(pool.ActiveNano-cpu, reserved)
	idle := split(pool.IdleNano, reserved)
	fees := split(pool.ChannelNano, handoffs)
	sent := split(pool.EgressNano, traffic)
	labor, ms := split(pool.LaborNano, reserved), split(pool.LaborMS, reserved)
	out := map[string]DeliveryExpense{}
	balance := pool.TotalNano
	for id := range members {
		v := DeliveryExpense{ActiveNano: variable[id] + running[id], IdleNano: idle[id], ChannelNano: fees[id], EgressNano: sent[id], LaborNano: labor[id], LaborMS: ms[id]}
		v.TotalNano = v.ActiveNano + v.IdleNano + v.ChannelNano + v.EgressNano + v.LaborNano
		balance -= v.TotalNano
		out[id] = v
	}
	if balance != 0 {
		return zero, nil, Conflict
	}
	return pool, out, nil
}
