package cost

type Item struct {
	TokenNano   *int64 `json:"tokenNano,omitempty"`
	RuntimeNano *int64 `json:"runtimeNano,omitempty"`
	Product     string `json:"product"`
	Environment string `json:"environment"`
	Resource    string `json:"resource,omitempty"`
	Measurement *Fact  `json:"measurement,omitempty"`
	Unit        string `json:"unit,omitempty"`
	Rate        *Rate  `json:"rate,omitempty"`
	ShareMinor  *int64 `json:"shareMinor,omitempty"`
	Gap         string `json:"gap,omitempty"`
}

type Team struct {
	TransfersPending bool    `json:"transfersPending"`
	Period           string  `json:"period"`
	Currency         string  `json:"currency"`
	Version          string  `json:"version"`
	Center           string  `json:"center"`
	Summary          Summary `json:"summary"`
	Items            []Item  `json:"items"`
	Incomplete       bool    `json:"incomplete"`
}

// A share in another account grants no access to its meter or rate.
func (b Book) Project(r Report, center string) Team {
	t := Team{Period: r.Period, Currency: r.Currency, Version: r.Version, Center: center, Summary: *r.Centers[center]}
	t.Incomplete = t.Summary.PendingCalls > 0
	if r.TransfersPending {
		for _, x := range r.Transfers {
			if x.From == center || x.To == center {
				t.TransfersPending = true
				t.Incomplete = true
			}
		}
	}
	account := b.Centers[center].Account
	// Two projects in one account can have distinct cost readers. Only
	// reveal a resource to a named beneficiary, or its sole account owner.
	single := true
	for id, c := range b.Centers {
		if id != center && c.Account == account {
			single = false
		}
	}
	allowed := func(key string) bool {
		if b.Meters[key].Account != account {
			return false
		}
		if single {
			return true
		}
		for _, a := range b.Assignments {
			if a.Meter == key && a.Weights[center] > 0 {
				return true
			}
		}
		return false
	}
	for _, e := range r.Entries {
		n, assigned := e.Shares[center]
		own := e.Resource.Account == account && (single || assigned)
		if !assigned && !own {
			continue
		}
		i := Item{Product: e.Resource.Product, Environment: e.Resource.Environment, Gap: e.Gap}
		if assigned {
			i.ShareMinor = &n
			i.RuntimeNano = e.RuntimeNano
			i.TokenNano = e.TokenNano
		}
		if own {
			i.Resource = e.Resource.Resource
			i.Rate = e.Resource.Rate
			i.Measurement = &e.Fact
			i.Unit = e.Fact.Unit
		}
		if i.Gap != "" {
			t.Incomplete = true
		}
		t.Items = append(t.Items, i)
	}
	for _, k := range r.Missing {
		m := b.Meters[k]
		if allowed(k) {
			t.Items = append(t.Items, Item{Product: m.Product, Environment: m.Environment, Resource: m.Resource, Unit: m.Unit, Gap: "missing_measurement"})
			t.Incomplete = true
		}
	}
	return t
}
