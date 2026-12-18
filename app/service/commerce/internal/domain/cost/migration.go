package cost

import "math"

// A migration is a one-time operation. The time spent warming a resource
// ends exactly at its first active sample. Neither interval is annualized.
type Effort struct {
	CPU     int64 `json:"cpuNs"`
	Running int64 `json:"runningMs"`
	Storage int64 `json:"byteMs,omitempty"`
}
type SiteUsage struct {
	Route  string            `json:"route"`
	Side   string            `json:"side"`
	Warm   map[string]Effort `json:"warm,omitempty"`
	Active map[string]Effort `json:"active"`
	Sent   int64             `json:"sentBytes"`
}
type MigrationTariff struct {
	CPU     Rate            `json:"cpu"`
	Storage Rate            `json:"storage"`
	Egress  Rate            `json:"egress"`
	Running map[string]Rate `json:"running"`
}
type MigrationCost struct {
	Warm    int64 `json:"warmNano"`
	Active  int64 `json:"activeNano"`
	Network int64 `json:"networkNano"`
	Sent    int64 `json:"sentBytes"`
	Total   int64 `json:"totalNano"`
}

func (t MigrationTariff) Measure(route string, pair []SiteUsage) (MigrationCost, error) {
	var m, empty MigrationCost
	if !id.MatchString(route) || len(pair) != 2 || len(t.Running) == 0 || !id.MatchString(t.CPU.Version) {
		return empty, Invalid
	}
	add := func(dst *int64, r Rate, n int64) error {
		if r.Version != t.CPU.Version {
			return Invalid
		}
		price, err := r.Nano(n)
		if err != nil {
			return err
		}
		if price > math.MaxInt64-m.Total {
			return Overflow
		}
		*dst += price
		m.Total += price
		return nil
	}
	units := func(dst *int64, key string, u Effort) error {
		if !id.MatchString(key) || u.Running <= 0 {
			return Invalid
		}
		if err := add(dst, t.Running[key], u.Running); err != nil {
			return err
		}
		if err := add(dst, t.CPU, u.CPU); err != nil {
			return err
		}
		return add(dst, t.Storage, u.Storage)
	}
	for i, site := range pair {
		if site.Route != route || site.Side != [2]string{"source", "target"}[i] || site.Sent <= 0 || len(site.Active) != len(t.Running) ||
			(i == 0 && len(site.Warm) != 0) || (i == 1 && len(site.Warm) == 0) {
			return empty, Incomplete
		}
		for k := range t.Running {
			u, ok := site.Active[k]
			if !ok {
				return empty, Incomplete
			}
			if err := units(&m.Active, k, u); err != nil {
				return empty, err
			}
		}
		for k, u := range site.Warm {
			if _, ok := t.Running[k]; !ok {
				return empty, Invalid
			}
			if err := units(&m.Warm, k, u); err != nil {
				return empty, err
			}
		}
		if site.Sent > math.MaxInt64-m.Sent {
			return empty, Overflow
		}
		if err := add(&m.Network, t.Egress, site.Sent); err != nil {
			return empty, err
		}
		m.Sent += site.Sent
	}
	if m.Total == 0 || m.Warm == 0 || m.Active == 0 {
		return empty, Incomplete
	}
	return m, nil
}
