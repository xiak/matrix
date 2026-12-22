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
		} else if v.Accepted != v.Delivered || v.Delivered > 0 && v.SentBytes == 0 || v.Attempts == 0 && v.SentBytes != 0 {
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
	pool, e := t.expense(channel, u)
	if e != nil {
		return zero, nil, e
	}
	cpu, e := t.processing(u)
	if e != nil {
		return zero, nil, e
	}
	if u.Attempts == 0 {
		// No dispatch work: even background CPU is a reservation expense.
		pool.IdleNano += pool.ActiveNano
		pool.ActiveNano = 0
		cpu = 0
	}
	if channel == "webhook" {
		handoffs = work
	}
	// The standby protects all held seats. Both TLS directions include
	// handshake, control and retries, even with no completed delivery.
	warm, migration, network := split(pool.WarmNano, reserved), split(pool.MigrationNano, reserved), split(pool.NetworkNano, reserved)
	variable := split(cpu, work)
	running := split(pool.ActiveNano-cpu, reserved)
	idle := split(pool.IdleNano, reserved)
	fees := split(pool.ChannelNano, handoffs)
	sent := split(pool.EgressNano, traffic)
	labor, ms := split(pool.LaborNano, reserved), split(pool.LaborMS, reserved)
	out := map[string]DeliveryExpense{}
	balance := pool.TotalNano
	for id := range members {
		v := DeliveryExpense{WarmNano: warm[id], MigrationNano: migration[id], NetworkNano: network[id], ActiveNano: variable[id] + running[id], IdleNano: idle[id], ChannelNano: fees[id], EgressNano: sent[id], LaborNano: labor[id], LaborMS: ms[id]}
		v.TotalNano = v.WarmNano + v.MigrationNano + v.NetworkNano + v.ActiveNano + v.IdleNano + v.ChannelNano + v.EgressNano + v.LaborNano
		balance -= v.TotalNano
		out[id] = v
	}
	if balance != 0 {
		return zero, nil, Conflict
	}
	return pool, out, nil
}

func (t DeliveryTariff) processing(u DeliveryUsage) (int64, error) {
	var total int64
	for _, v := range u.Active {
		n, e := t.CPU.Nano(v.CPU)
		if e != nil {
			return 0, e
		}
		if n > math.MaxInt64-total {
			return 0, Overflow
		}
		total += n
	}
	return total, nil
}

// VariableDelivery isolates costs already included in the blended bundle.
// Instance time, duty coverage and idle CPU are paid for by capacity.
func (t DeliveryTariff) VariableDelivery(u DeliveryUsage, expense DeliveryExpense) (int64, error) {
	if u.Attempts == 0 {
		return 0, nil
	}
	cpu, e := t.processing(u)
	if e != nil {
		return 0, e
	}
	if expense.ChannelNano < 0 || expense.EgressNano < 0 || cpu > expense.ActiveNano || cpu > math.MaxInt64-expense.ChannelNano || cpu+expense.ChannelNano > math.MaxInt64-expense.EgressNano {
		return 0, Invalid
	}
	return cpu + expense.ChannelNano + expense.EgressNano, nil
}

// ReservedShares uses the same rounding and weights for the locked
// capacity rate as allocation uses for the underlying fixed costs.
func ReservedShares(hourlyNano int64, members map[string]DeliveryLoad) (map[string]int64, error) {
	weights := make(map[string]int64, len(members))
	for k, v := range members {
		weights[k] = v.Reserved
	}
	parts := split(hourlyNano, weights)
	if len(parts) == 0 {
		return nil, Invalid
	}
	for _, n := range parts {
		if n <= 0 {
			return nil, Invalid
		}
	}
	return parts, nil
}
