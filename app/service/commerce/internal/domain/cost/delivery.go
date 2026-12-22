package cost

import "math"

// DeliveryTariff applies once per deployment. Its running rates
// include reserved memory and disk but exclude CPU, network and labor.
type DeliveryTariff struct {
	CPU      Rate            `json:"cpu"`
	Running  map[string]Rate `json:"running"`
	Webhook  Rate            `json:"webhook"`
	Email    Rate            `json:"email"`
	Egress   Rate            `json:"egress"`
	Labor    Rate            `json:"labor"`
	LaborBPS int64           `json:"laborBps"`
}

type DeliveryUsage struct {
	Active         map[string]Effort `json:"active"`
	Idle           map[string]Effort `json:"idle"`
	Attempts       int64             `json:"attempts"`
	Accepted       int64             `json:"accepted"`
	Delivered      int64             `json:"delivered"`
	SentBytes      int64             `json:"sentBytes"`
	ReservedMS     int64             `json:"reservedMs"`
	InterventionMS int64             `json:"interventionMs"`
}

type DeliveryExpense struct {
	ActiveNano  int64 `json:"activeNano"`
	IdleNano    int64 `json:"idleNano"`
	ChannelNano int64 `json:"channelNano"`
	EgressNano  int64 `json:"egressNano"`
	LaborNano   int64 `json:"laborNano"`
	LaborMS     int64 `json:"laborMs"`
	TotalNano   int64 `json:"totalNano"`
}

func (t DeliveryTariff) Valid() bool {
	if !id.MatchString(t.CPU.Version) || t.LaborBPS < 1 || t.LaborBPS > 10000 || len(t.Running) == 0 {
		return false
	}
	for _, r := range []Rate{t.CPU, t.Webhook, t.Email, t.Egress, t.Labor} {
		if r.Version != t.CPU.Version || r.Block < 1 || r.Minor < 1 {
			return false
		}
	}
	for k, r := range t.Running {
		if !id.MatchString(k) || r.Version != t.CPU.Version || r.Block < 1 || r.Minor < 1 {
			return false
		}
	}
	return true
}

func (t DeliveryTariff) Capacity(effort map[string]Effort) (int64, error) {
	if len(effort) == 0 || len(effort) != len(t.Running) || t.CPU.Version == "" {
		return 0, Incomplete
	}
	var total int64
	for k, u := range effort {
		r := t.Running[k]
		if r.Version != t.CPU.Version || u.Running <= 0 || u.CPU < 0 || u.Storage != 0 {
			return 0, Incomplete
		}
		cpu, e := t.CPU.Nano(u.CPU)
		if e != nil {
			return 0, e
		}
		running, e := r.Nano(u.Running)
		if e != nil {
			return 0, e
		}
		if cpu > math.MaxInt64-running || total > math.MaxInt64-running-cpu {
			return 0, Overflow
		}
		total += cpu + running
	}
	return total, nil
}

// An accepted email is billable even if the recipient has not opened it.
// The webhook rate is per attempt. Neither kind of retry creates more sales.
func (t DeliveryTariff) Expense(channel string, u DeliveryUsage) (DeliveryExpense, error) {
	if u.Delivered < 1 {
		return DeliveryExpense{}, Incomplete
	}
	return t.expense(channel, u)
}

func (t DeliveryTariff) expense(channel string, u DeliveryUsage) (DeliveryExpense, error) {
	var zero, v DeliveryExpense
	if !t.Valid() || u.ReservedMS <= 0 || u.InterventionMS < 0 || u.Attempts < u.Delivered || u.Delivered < 0 || u.SentBytes < 0 || u.Attempts == 0 && u.SentBytes > 0 {
		return zero, Incomplete
	}
	var err error
	if v.ActiveNano, err = t.Capacity(u.Active); err != nil {
		return zero, err
	}
	if len(u.Idle) > 0 {
		if v.IdleNano, err = t.Capacity(u.Idle); err != nil {
			return zero, err
		}
	}
	for service, usage := range u.Active {
		if usage.Running > u.ReservedMS-u.Idle[service].Running {
			return zero, Conflict
		}
	}
	switch channel {
	case "inbox":
		if u.Accepted != 0 || u.SentBytes != 0 || u.Attempts != u.Delivered {
			return zero, Conflict
		}
	case "webhook", "email":
		if u.Accepted != u.Delivered || u.Delivered > 0 && u.SentBytes == 0 {
			return zero, Incomplete
		}
		if channel == "webhook" {
			v.ChannelNano, err = t.Webhook.Nano(u.Attempts)
		} else {
			v.ChannelNano, err = t.Email.Nano(u.Accepted)
		}
		if err != nil {
			return zero, err
		}
	default:
		return zero, Invalid
	}
	if v.EgressNano, err = t.Egress.Nano(u.SentBytes); err != nil {
		return zero, err
	}
	// Allocate the duty roster once per deployment, not once per container.
	allocated, err := scaled(u.ReservedMS, t.LaborBPS, 10000)
	if err != nil || allocated > math.MaxInt64-u.InterventionMS {
		return zero, Overflow
	}
	v.LaborMS = allocated + u.InterventionMS
	if v.LaborNano, err = t.Labor.Nano(v.LaborMS); err != nil {
		return zero, err
	}
	for _, x := range []int64{v.ActiveNano, v.IdleNano, v.ChannelNano, v.EgressNano, v.LaborNano} {
		if v.TotalNano > math.MaxInt64-x {
			return zero, Overflow
		}
		v.TotalNano += x
	}
	return v, nil
}
