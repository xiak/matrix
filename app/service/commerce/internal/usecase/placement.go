package usecase

import (
	"math"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// SearchCapacity records approved whole-stack reservations. The reference mix
// models occupied slots, not spare capacity or a list of other customer IDs.
type SearchCapacity struct {
	Prediction     *cost.Prediction            `json:"prediction,omitempty"`
	Elastic        []string                    `json:"elastic,omitempty"`
	IdleSeconds    int64                       `json:"idleSeconds,omitempty"`
	TenancyTariff  string                      `json:"tenancyTariff"`
	AuditTariff    string                      `json:"auditTariff"`
	Shared         map[string]cost.Reservation `json:"shared"`
	Dedicated      map[string]cost.Reservation `json:"dedicated"`
	SharedProfiles []string                    `json:"sharedProfiles"`
}

func (w Workbench) valid(p Policy) bool {
	if !w.Template.Valid() || !quote.ValidSolutionID(w.Alias) || w.TargetBPS < 0 || w.TargetBPS >= 10000 {
		return false
	}
	if w.ELK == nil {
		return w.Template.AuditIsolation == ""
	}
	tenant := p.Studies[w.ELK.TenancyTariff]
	if !p.validFleet(w.ELK) || w.TargetBPS == 0 || w.Template.AuditIsolation == "" || tenant.Scope.Product != "tenancy" || tenant.Scope.Environment != "sandbox" || len(tenant.Pool) > 0 || len(tenant.Scope.Resources) != 2 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range tenant.Scope.Resources {
		if (r.Service != "web" && r.Service != "postgres") || seen[r.Service] || (r.Service == "postgres") != (r.Storage != "") || w.Reservations[r.Service].MilliCPU <= 0 {
			return false
		}
		seen[r.Service] = true
	}
	var tenancy, audit quote.Offer
	for _, o := range p.Offers {
		switch o.Product {
		case "tenancy":
			tenancy = o
		case "business-audit":
			audit = o
		}
	}
	for _, pair := range w.Template.Pairs {
		if tenancy.Profile(pair.Tenancy).ID == "" || audit.Profile(pair.Audit).Placement == "" {
			return false
		}
	}
	return tenancy.Isolation == w.Template.Isolation && audit.Isolation == w.Template.AuditIsolation
}

func reserved(p quote.Profile) (daily, retained int64, err error) {
	for _, l := range p.Limits {
		if l.Min != l.Max || l.Min != l.Preset {
			return 0, 0, quote.Unavailable
		}
	}
	daily = p.Limits["eventsPerDay"].Preset
	size, days := p.Limits["maxEventBytes"].Preset, p.Limits["retentionDays"].Preset
	if daily <= 0 || size <= 0 || days <= 0 || daily > math.MaxInt64/size/days {
		return 0, 0, quote.Invalid
	}
	return daily, daily * size * days, nil
}

func (p Policy) searchForecast(o quote.Offer, profile quote.Profile, now time.Time) (cost.Forecast, error) {
	empty := cost.Forecast{}
	config := p.Workbench.ELK
	scope := p.Studies[config.AuditTariff].Scope
	if scope.Product != o.Product || scope.Environment != "sandbox" || o.Isolation != p.Workbench.Template.AuditIsolation ||
		len(scope.Resources) != 5 || p.Book.Currency != o.Currency || len(config.SharedProfiles) > 64 {
		return empty, quote.Unavailable
	}
	seen := map[string]bool{}
	for _, r := range scope.Resources {
		if !slices.Contains([]string{"web", "postgres", "elasticsearch", "logstash", "kibana"}, r.Service) || seen[r.Service] || (r.Service == "postgres") != (r.Storage != "") {
			return empty, quote.Unavailable
		}
		seen[r.Service] = true
	}
	daily, raw, err := reserved(profile)
	if err != nil {
		return empty, err
	}
	if profile.Placement == "dedicated" {
		return scope.Forecast(p.Book, config.Dedicated, 1, raw, now)
	}
	if profile.Placement != "shared" {
		return empty, quote.Unavailable
	}
	var total, storage int64
	// Never assume extra subscribers for a placement not in the approved
	// mix. A first or last customer must cover the entire stack.
	mix, resources, state, err := p.candidate(o, profile, now)
	if err != nil {
		return empty, err
	}
	if state != nil {
		scope = p.Studies[state.study].Scope
	}
	for _, id := range mix {
		member := o.Profile(id)
		if member.Placement != "shared" {
			return empty, quote.Unavailable
		}
		amount, bytes, err := reserved(member)
		if err != nil || amount > math.MaxInt64-total || bytes > math.MaxInt64-storage {
			return empty, quote.Overflow
		}
		total += amount
		storage += bytes
	}
	f, err := scope.Forecast(p.Book, resources, 1, storage, now)
	if err != nil {
		return empty, err
	}
	portion, err := f.Portion(daily, total)
	if err != nil || state == nil {
		return portion, err
	}
	if state.Calibrated {
		// Until a second independent window confirms a decrease, give the
		// previous comparable reservation equal weight for pricing only.
		prior, err := scope.Forecast(p.Book, state.sample.Prior, 1, storage, now)
		if err != nil {
			return empty, err
		}
		previous, err := prior.Portion(daily, total)
		if err != nil {
			return empty, err
		}
		portion, err = portion.ProtectPrice(previous)
		if err != nil {
			return empty, err
		}
	}
	return p.withStandby(state.study, portion, now)
}

// All readers, including the downstream receipt verifier, must use the
// same protected offer. The approved catalogue floor is never discounted.
func (p Policy) searchPrices(o quote.Offer) (map[string]quote.Pricing, error) {
	rules := p.Pricing[o.Product]
	now, err := time.Parse("2006-01", p.Book.Period)
	if err != nil || o.PricingVersion == "" || len(rules) != len(o.Profiles) {
		return nil, quote.Unavailable
	}
	if p.placement != nil {
		now = p.placement.at
	}
	for _, slot := range p.Workbench.ELK.SharedProfiles {
		if o.Profile(slot).Placement != "shared" {
			return nil, quote.Unavailable
		}
	}
	out := make(map[string]quote.Pricing, len(rules))
	for _, profile := range o.Profiles {
		rule, ok := rules[profile.ID]
		if !ok || rule.TargetBPS != p.Workbench.TargetBPS || rule.ForecastMinor <= 0 {
			return nil, quote.Unavailable
		}
		f, err := p.searchForecast(o, profile, now)
		if (err == quote.Outside || err == cost.Exhausted) && p.placement != nil {
			out[profile.ID] = rule
			continue
		}
		if err != nil {
			return nil, err
		}
		if f.TotalNano <= 0 {
			return nil, quote.Unavailable
		}
		rule.ForecastMinor = max(rule.ForecastMinor, 1+(max(f.TotalNano, f.PricingBasisNano)-1)/10000000)
		out[profile.ID] = rule
	}
	return out, nil
}

func (p Policy) projectedLine(buyer string, item quote.LineItem, audit quote.Offer, now time.Time) (ResourceCost, error) {
	w := p.Workbench
	line := ResourceCost{Product: item.Product}
	var rule quote.Pricing
	var err error
	if w.ELK != nil && item.Product == "business-audit" {
		id := item.Selected.Profile
		line.Forecast, err = p.searchForecast(audit, audit.Profile(id), now)
		if err != nil {
			return line, err
		}
		rule = p.Pricing[item.Product][id]
		rule.MinimumMinor = audit.Profile(id).MinimumMinor
	} else {
		// Presales uses the approved reference tariff, never an arbitrary
		// customer's resources or a purchase order supplied by the browser.
		source := p.Studies[item.Product]
		if w.ELK != nil {
			source = p.Studies[w.ELK.TenancyTariff]
		} else if source.Buyer != buyer {
			return line, Denied
		}
		if source.Scope.Product != item.Product || source.Scope.Environment != "sandbox" || len(source.Pool) > 0 {
			return line, Denied
		}
		volume, storage := item.Selected.Selection["enterprises"], int64(0)
		if item.Product == "business-audit" {
			volume = item.Selected.Selection["eventsPerDay"]
			storage = item.Selected.Estimates["retainedRawLimit"]
			if storage <= 0 {
				return line, quote.Outside
			}
		}
		line.Forecast, err = source.Scope.Forecast(p.Book, w.Reservations, volume, storage, now)
		if err != nil {
			return line, err
		}
		rule = quote.Pricing{TargetBPS: w.TargetBPS, ForecastMinor: 1 + (line.Forecast.TotalNano-1)/10000000, BudgetMinor: p.Book.Centers[source.Scope.Center].BudgetMinor}
	}
	if line.Forecast.TotalNano <= 0 {
		return line, quote.Unavailable
	}
	line.Assessment, err = rule.Assess(*item.Selected.TotalMinor, line.Forecast.TotalNano, 1, 1)
	return line, err
}
