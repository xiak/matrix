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
	Protection bool            `json:"protection,omitempty"`
	CPU        Rate            `json:"cpu"`
	Storage    Rate            `json:"storage"`
	Egress     Rate            `json:"egress"`
	Running    map[string]Rate `json:"running"`
}
type MigrationCost struct {
	BySite     map[string]int64 `json:"bySiteNano,omitempty"`
	Resilience int64            `json:"resilienceNano,omitempty"`
	Warm       int64            `json:"warmNano"`
	Active     int64            `json:"activeNano"`
	Network    int64            `json:"networkNano"`
	Sent       int64            `json:"sentBytes"`
	Total      int64            `json:"totalNano"`
}

func (t MigrationTariff) Measure(route string, pair []SiteUsage) (MigrationCost, error) {
	var m, empty MigrationCost
	roles := []string{"source", "target"}
	if t.Protection {
		roles = []string{"primary", "standby", "edge"}
		m.BySite = map[string]int64{}
	}
	if !id.MatchString(route) || len(pair) != len(roles) || len(t.Running) == 0 || !id.MatchString(t.CPU.Version) {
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
		before := m.Total
		components := t.Running
		if t.Protection {
			if i == 2 {
				components = map[string]Rate{"web": t.Running["web"], "postgres": t.Running["postgres"]}
			}
			if len(site.Warm) != len(components)-1 || site.Active["postgres"].Storage <= 0 || site.Warm["postgres"].Storage <= 0 || site.Active["web"].Running <= 0 {
				return empty, Incomplete
			}
			for k := range components {
				if k != "web" && site.Warm[k].Running <= 0 {
					return empty, Incomplete
				}
			}
		} else if i == 0 && len(site.Warm) != 0 || i == 1 && len(site.Warm) == 0 {
			return empty, Incomplete
		}
		if site.Route != route || site.Side != roles[i] || site.Sent <= 0 || len(site.Active) != len(components) {
			return empty, Incomplete
		}
		for k := range components {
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
		if t.Protection {
			m.BySite[site.Side] = m.Total - before
			// Both additional sites and all replication traffic are incremental.
			if i == 0 {
				m.Resilience = m.Network
			} else {
				m.Resilience += m.Total - before
			}
		}
	}
	if m.Total == 0 || m.Warm == 0 || m.Active == 0 {
		return empty, Incomplete
	}
	return m, nil
}
