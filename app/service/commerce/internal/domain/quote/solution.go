package quote

import (
	"math"
	"slices"
	"time"
)

// The first reviewed template connects a customer application, enterprise
// onboarding and independently subscribable business auditing. There is no
// free-form script, address, account or resource selector in a portable plan.
type Template struct {
	Version   string          `json:"version"`
	Region    string          `json:"region"`
	Isolation string          `json:"isolation"`
	Pairs     []Qualification `json:"pairs"`
}
type Qualification struct {
	Tenancy        string `json:"tenancy"`
	Audit          string `json:"audit"`
	Evidence       string `json:"evidence"`
	MaxPeakSeconds int64  `json:"maxPeakSeconds"`
	OnlineDays     int64  `json:"onlineDays"`
}

func (t Template) Valid() bool {
	if !key.MatchString(t.Version) || !key.MatchString(t.Region) || !key.MatchString(t.Isolation) || len(t.Pairs) < 1 || len(t.Pairs) > 64 {
		return false
	}
	seen := map[[2]string]bool{}
	for _, p := range t.Pairs {
		k := [2]string{p.Tenancy, p.Audit}
		if !key.MatchString(p.Tenancy) || !key.MatchString(p.Audit) || !key.MatchString(p.Evidence) || p.MaxPeakSeconds <= 0 || p.MaxPeakSeconds > 86400 || p.OnlineDays < 1 || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

type Brief struct {
	Template    string `json:"template"`
	Region      string `json:"region"`
	Isolation   string `json:"isolation"`
	Environment string `json:"environment"`
	Recovery    string `json:"recovery"`
	Needs       Values `json:"needs"`
	BudgetMinor int64  `json:"budgetMinor"`
}
type Choice struct {
	Mode      string `json:"mode"`
	Profile   string `json:"profile,omitempty"`
	Selection Values `json:"selection,omitempty"`
}
type Option struct {
	Tenancy  Choice `json:"tenancy"`
	Audit    Choice `json:"audit"`
	Identity string `json:"identity"`
}
type LineItem struct {
	Product     string    `json:"product"`
	Revision    string    `json:"revision"`
	Seller      string    `json:"seller"`
	RateVersion string    `json:"rateVersion"`
	Terms       string    `json:"terms"`
	Selected    Candidate `json:"selected"`
}
type Blueprint struct {
	Brief            Brief       `json:"brief"`
	Option           Option      `json:"option"`
	Links            [][3]string `json:"links"`
	RawBytes         Values      `json:"rawBytes"`
	Evidence         string      `json:"evidence"`
	Items            []LineItem  `json:"items"`
	Currency         string      `json:"currency"`
	MonthlyMinor     int64       `json:"monthlyMinor"`
	BudgetDeltaMinor int64       `json:"budgetDeltaMinor"`
	Fingerprint      string      `json:"fingerprint"`
}
type Recommendation struct {
	Blueprint
	Requests []Request `json:"-"`
}

func (b Brief) raw() (Values, error) {
	v := b.Needs
	dimensions := []string{"enterprises", "retentionHours", "eventsPerDay", "typicalBytes", "maxEventBytes", "eventsPerSecond", "peakSeconds", "onlineDays", "retentionDays", "concurrentQueries", "maxExport"}
	if len(v) != len(dimensions) || b.BudgetMinor < 1 || b.Environment != "sandbox" || b.Recovery != "best-effort" {
		return nil, Invalid
	}
	for _, name := range dimensions {
		if value, ok := v[name]; !ok || value < 0 || name != "maxExport" && value == 0 {
			return nil, Invalid
		}
	}
	if v["typicalBytes"] > v["maxEventBytes"] || v["onlineDays"] > v["retentionDays"] || v["peakSeconds"] > 86400 {
		return nil, Outside
	}
	if v["eventsPerDay"] > math.MaxInt64/v["typicalBytes"] {
		return nil, Overflow
	}
	daily := v["eventsPerDay"] * v["typicalBytes"]
	if daily > math.MaxInt64/v["retentionDays"] {
		return nil, Overflow
	}
	return Values{"daily": daily, "online": daily * v["onlineDays"], "retained": daily * v["retentionDays"]}, nil
}

func (t Template) Recommend(b Brief, option Option, tenant, audit Offer, now time.Time) (Recommendation, error) {
	none := Recommendation{}
	raw, err := b.raw()
	if err != nil {
		return none, err
	}
	if !t.Valid() || b.Template != t.Version || b.Region != t.Region || b.Isolation != t.Isolation || tenant.Product != "tenancy" || audit.Product != "business-audit" || tenant.Seller != audit.Seller || tenant.Currency != audit.Currency || tenant.Currency != "CNY" || tenant.Terms != audit.Terms || tenant.Terms != "monthly-trial-no-payment" {
		return none, Unavailable
	}
	if option.Identity != "enterprise" && option.Identity != "application" {
		return none, Invalid
	}
	needs := b.Needs
	req := func(o Offer, choice Choice, v Values) Request {
		return Request{Product: o.Product, Revision: o.Revision, Region: t.Region, Isolation: t.Isolation, Currency: o.Currency, Mode: choice.Mode, Profile: choice.Profile, Selection: choice.Selection, Needs: v}
	}
	a := req(tenant, option.Tenancy, Values{"enterprises": needs["enterprises"], "retentionHours": needs["retentionHours"]})
	q := req(audit, option.Audit, Values{"eventsPerDay": needs["eventsPerDay"], "retentionDays": needs["retentionDays"], "eventsPerSecond": needs["eventsPerSecond"], "maxPending": needs["eventsPerDay"], "maxEventBytes": needs["maxEventBytes"], "concurrentQueries": needs["concurrentQueries"], "maxExport": needs["maxExport"]})
	tenants, err := tenant.Evaluate(a, now)
	if err != nil {
		return none, err
	}
	audits, err := audit.Evaluate(q, now)
	if err != nil {
		return none, err
	}
	choices := []Blueprint{}
	line := func(o Offer, c Candidate) LineItem {
		return LineItem{o.Product, o.Revision, o.Seller, o.RateVersion, o.Terms, c}
	}
	for _, pair := range t.Pairs {
		if pair.MaxPeakSeconds < needs["peakSeconds"] || pair.OnlineDays < needs["onlineDays"] {
			continue
		}
		for _, x := range tenants {
			if x.Profile != pair.Tenancy {
				continue
			}
			for _, y := range audits {
				if y.Profile != pair.Audit {
					continue
				}
				if x.TotalMinor == nil || y.TotalMinor == nil {
					return none, Unavailable
				}
				if *x.TotalMinor > math.MaxInt64-*y.TotalMinor {
					return none, Overflow
				}
				origin := "client"
				if option.Identity == "enterprise" {
					origin = "tenancy"
				}
				plan := Blueprint{Brief: b, Option: option, RawBytes: raw, Evidence: pair.Evidence, Currency: a.Currency, MonthlyMinor: *x.TotalMinor + *y.TotalMinor,
					Links: [][3]string{{"client", "tenancy", "onboard"}, {"client", "business-audit", "events"}, {origin, "business-audit", "identity"}},
					Items: []LineItem{line(tenant, x), line(audit, y)}}
				plan.BudgetDeltaMinor = plan.MonthlyMinor - b.BudgetMinor
				plan.Fingerprint = digest("solution.trial.v1", t, plan)
				choices = append(choices, plan)
			}
		}
	}
	if len(choices) == 0 {
		return none, Outside
	}
	slices.SortStableFunc(choices, func(a, b Blueprint) int {
		if a.MonthlyMinor < b.MonthlyMinor {
			return -1
		}
		if a.MonthlyMinor > b.MonthlyMinor {
			return 1
		}
		return 0
	})
	return Recommendation{choices[0], []Request{a, q}}, nil
}
func ValidSolutionID(v string) bool { return len(v) <= 64 && key.MatchString(v) }
