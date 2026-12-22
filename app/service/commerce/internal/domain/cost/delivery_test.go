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

func TestEmptyReservationsAllocateBackgroundCostWithoutSales(t *testing.T) {
	rate := Rate{Version: "v1", Minor: 1, Block: 1}
	rates := DeliveryTariff{CPU: rate, Running: map[string]Rate{"router": rate}, Labor: rate, LaborBPS: 1000, Email: rate, Webhook: rate, Egress: rate}
	members := map[string]DeliveryLoad{"audit": {Reserved: 3}, "tenancy": {Reserved: 2}}
	u := DeliveryUsage{Active: map[string]Effort{"router": {Running: 20, CPU: 5}}, ReservedMS: 20}
	for _, channel := range []string{"inbox", "webhook", "email"} {
		if _, e := rates.Expense(channel, u); e == nil {
			t.Fatal("dedicated window changed")
		}
		total, parts, e := rates.AllocateDelivery(channel, u, members)
		if e != nil || total.ActiveNano+total.ChannelNano+total.EgressNano != 0 || total.IdleNano != 25*nanoPerMinor || parts["audit"].IdleNano != 15*nanoPerMinor || parts["tenancy"].TotalNano+parts["audit"].TotalNano != total.TotalNano {
			t.Fatal(channel, total, parts, e)
		}
	}
	s, e := ReservedShares(11, members)
	if e != nil || s["audit"] != 7 || s["tenancy"] != 4 {
		t.Fatal(s, e)
	}
	u.Attempts = 2
	u.SentBytes = 8
	members["audit"] = DeliveryLoad{Reserved: 3, Attempts: 2, SentBytes: 8}
	total, parts, e := rates.AllocateDelivery("webhook", u, members)
	if e != nil || parts["audit"].ChannelNano != 2*nanoPerMinor || parts["tenancy"].ChannelNano != 0 || total.EgressNano != 8*nanoPerMinor {
		t.Fatal("failed handoffs", total, parts, e)
	}
	if v, e := rates.VariableDelivery(u, total); e != nil || v != 15*nanoPerMinor {
		t.Fatal(v, e)
	}
	members["audit"] = DeliveryLoad{Reserved: 3, Attempts: 2, SentBytes: 7}
	members["tenancy"] = DeliveryLoad{Reserved: 2, SentBytes: 1}
	if _, _, e := rates.AllocateDelivery("webhook", u, members); e == nil {
		t.Fatal("assigned bytes to an idle subscription")
	}
}

func TestPoolDeliveryConservesEachCharge(t *testing.T) {
	rate := Rate{Version: "pool", Minor: 1, Block: 1}
	rates := DeliveryTariff{CPU: rate, Running: map[string]Rate{"router": rate}, Webhook: rate, Email: rate, Egress: rate, Labor: rate, LaborBPS: 1000}
	usage := DeliveryUsage{Active: map[string]Effort{"router": {CPU: 8, Running: 10}}, Idle: map[string]Effort{"router": {Running: 20}}, ReservedMS: 30, InterventionMS: 2, Attempts: 4, Accepted: 2, Delivered: 2, SentBytes: 10}
	loads := map[string]DeliveryLoad{
		"audit":   {Reserved: 3, Attempts: 3, Accepted: 1, Delivered: 1, SentBytes: 4},
		"tenancy": {Reserved: 2, Attempts: 1, Accepted: 1, Delivered: 1, SentBytes: 6},
	}
	for _, channel := range []string{"webhook", "email"} {
		pool, items, e := rates.AllocateDelivery(channel, usage, loads)
		if e != nil {
			t.Fatal(e)
		}
		a, b := items["audit"], items["tenancy"]
		fee := int64(3)
		if channel == "email" {
			fee = 1
		}
		if a.ActiveNano != 12*nanoPerMinor || a.IdleNano != 12*nanoPerMinor || a.ChannelNano != fee*nanoPerMinor || a.EgressNano != 4*nanoPerMinor || a.LaborMS != 3 || a.LaborNano != 3*nanoPerMinor || a.TotalNano+b.TotalNano != pool.TotalNano {
			t.Fatal("lost or crossed allocation", a, b, pool)
		}
	}
	for _, v := range []DeliveryLoad{
		{Reserved: 3, Attempts: 2, Delivered: 1, Accepted: 1, SentBytes: 4},
		{Reserved: 3, Attempts: 3, Delivered: 1, Accepted: 1, SentBytes: 5},
		{Reserved: 3, Attempts: 3, Delivered: 1, Accepted: 0, SentBytes: 4},
		{Reserved: math.MaxInt64, Attempts: 3, Delivered: 1, Accepted: 1, SentBytes: 4},
	} {
		if _, _, e := rates.AllocateDelivery("webhook", usage, map[string]DeliveryLoad{"audit": v, "tenancy": loads["tenancy"]}); e == nil {
			t.Fatal("unbalanced or overflowing pool")
		}
	}
	loads["tenancy"] = DeliveryLoad{Reserved: 2}
	loads["audit"] = DeliveryLoad{Reserved: 3, Attempts: 4, Delivered: 2, Accepted: 2, SentBytes: 10}
	_, items, e := rates.AllocateDelivery("webhook", usage, loads)
	quiet := items["tenancy"]
	if e != nil || quiet.ActiveNano != 4*nanoPerMinor || quiet.ChannelNano+quiet.EgressNano != 0 || quiet.IdleNano != 8*nanoPerMinor || quiet.LaborMS != 2 {
		t.Fatal("wrong standby cost", quiet, e)
	}
	rates.Running["router"] = Rate{Version: "pool", Minor: 1, Block: 100000000}
	rates.CPU = Rate{Version: "pool", Minor: 1, Block: 80000000}
	_, items, e = rates.AllocateDelivery("webhook", usage, loads)
	if e != nil || items["audit"].ActiveNano != 2 || items["tenancy"].ActiveNano != 0 {
		t.Fatal("lost remainder", items, e)
	}
}
func TestStandbyCostsConserveBothDirectionsAndSeatShares(t *testing.T) {
	rate := Rate{Version: "trial", Block: 10000000, Minor: 1}
	warm := map[string]Effort{"rabbitmq": {Running: 11, CPU: 2}, "matrix-notification": {Running: 10, CPU: 1}}
	active := map[string]Effort{"rabbitmq": {Running: 80, CPU: 4}, "matrix-notification": {Running: 75, CPU: 2}}
	tariff := DeliveryTariff{CPU: rate, Running: map[string]Rate{"rabbitmq": rate, "matrix-notification": rate}, Labor: rate, LaborBPS: 1000, Email: rate, Webhook: rate, Egress: rate}
	u := DeliveryUsage{Active: active, Attempts: 5, Delivered: 5, ReservedMS: 100}
	seats := map[string]DeliveryLoad{"audit": {Reserved: 3, Delivered: 5, Attempts: 5}, "tenancy": {Reserved: 2}}
	base, _, err := tariff.AllocateDelivery("inbox", u, seats)
	if err != nil {
		t.Fatal(err)
	}
	u.Transit = &PoolTransit{Site: "east", Warm: warm, Migration: active, Sent: 10, Received: 11, Returned: 5}
	bill, parts, err := tariff.AllocateDelivery("inbox", u, seats)
	if err != nil || bill.WarmNano != 24 || bill.MigrationNano != 161 || bill.NetworkNano != 21 || bill.TotalNano != base.TotalNano+206 ||
		parts["audit"].NetworkNano != 13 || parts["tenancy"].NetworkNano != 8 || parts["audit"].TotalNano+parts["tenancy"].TotalNano != bill.TotalNano {
		t.Fatal(bill, parts, err)
	}
	for _, change := range []func(*PoolTransit){
		func(p *PoolTransit) { p.Sent = math.MaxInt64 },
		func(p *PoolTransit) { p.Received = -1 },
		func(p *PoolTransit) { p.Warm = nil },
		func(p *PoolTransit) {
			p.Migration = map[string]Effort{"rabbitmq": {Running: 100}, "matrix-notification": {Running: 99}}
		},
		func(p *PoolTransit) { p.Site = "home" },
	} {
		v := *u.Transit
		change(&v)
		bad := u
		bad.Transit = &v
		if _, _, err := tariff.AllocateDelivery("inbox", bad, seats); err == nil {
			t.Fatal("invalid regional cost accepted", v)
		}
	}
}
