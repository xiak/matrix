package cost

import (
	"math"
	"testing"
)

func TestDeliveryExpense(t *testing.T) {
	// One fen per block makes a duplicated reservation visible in whole units.
	rate := Rate{Version: "trial", Block: 1, Minor: 1}
	rates := DeliveryTariff{CPU: rate, Running: map[string]Rate{"queue": rate, "router": rate}, Webhook: rate, Email: rate, Egress: rate, Labor: rate, LaborBPS: 1000}
	u := DeliveryUsage{
		Active:   map[string]Effort{"queue": {Running: 40, CPU: 4}, "router": {Running: 40, CPU: 9}},
		Idle:     map[string]Effort{"queue": {Running: 60, CPU: 1}, "router": {Running: 60}},
		Attempts: 5, Accepted: 1, Delivered: 1, SentBytes: 7, ReservedMS: 100, InterventionMS: 3}
	for channel, fee := range map[string]int64{"webhook": 5, "email": 1} {
		v, e := rates.Expense(channel, u)
		if e != nil || v.ActiveNano != 93*nanoPerMinor || v.IdleNano != 121*nanoPerMinor || v.ChannelNano != fee*nanoPerMinor || v.EgressNano != 7*nanoPerMinor || v.LaborMS != 13 || v.TotalNano != (234+fee)*nanoPerMinor {
			t.Fatal(channel, v, e)
		}
	}
	if _, e := rates.Expense("inbox", u); e != Conflict {
		t.Fatal("external fees on an inbox")
	}
	u.Attempts, u.Accepted, u.SentBytes = 1, 0, 0
	if v, e := rates.Expense("inbox", u); e != nil || v.ChannelNano+v.EgressNano != 0 || v.TotalNano != 227*nanoPerMinor {
		t.Fatal(v, e)
	}
	for _, change := range []func(*DeliveryUsage){
		func(v *DeliveryUsage) { v.Idle = map[string]Effort{"queue": {Running: 60}} },
		func(v *DeliveryUsage) { v.InterventionMS = -1 },
		func(v *DeliveryUsage) { v.ReservedMS = 99 },
		func(v *DeliveryUsage) { v.InterventionMS = math.MaxInt64 },
		func(v *DeliveryUsage) {
			v.Active = map[string]Effort{"queue": {Running: 40, CPU: math.MaxInt64}, "router": {Running: 40}}
		},
	} {
		bad := u
		change(&bad)
		if _, e := rates.Expense("inbox", bad); e == nil {
			t.Fatal("incomplete, negative or overflowing reading", bad)
		}
	}
	rates.Egress.Version = "stale"
	if _, e := rates.Expense("inbox", u); e == nil {
		t.Fatal("mixed tariff revisions")
	}
}
