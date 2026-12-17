package usecase

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// An operator-approved trial connects a confirmed quote to provider
// meters. Neither the buyer nor the collector supplies prices or owners.
type TokenStudy struct {
	Product string          `json:"product"`
	Buyer   string          `json:"buyer"`
	Quote   string          `json:"quote"`
	Rates   cost.TokenRates `json:"rates"`
}

func (t TokenStudy) valid(bound map[[2]string]bool) bool {
	k := [2]string{t.Buyer, t.Quote}
	if t.Buyer == "" || t.Quote == "" || bound[k] {
		return false
	}
	bound[k] = true
	return true
}

// This slice sells a fixed monthly allowance, with an expected token mix
// and a separate hard output cap. Forecast from the approved meter rates
// before the existing quotation engine protects the discounted price.
func (p Policy) tokenPrices(o quote.Offer) (map[string]quote.Pricing, error) {
	rules := p.Pricing[o.Product]
	t, ok := p.Tokens[o.Product]
	if !ok {
		return rules, nil
	}
	if o.Currency != p.Book.Currency || o.PricingVersion == "" || !t.Rates.Valid(p.Book, o.Product, o.RateVersion) || len(o.Profiles) != 1 || len(rules) != 1 {
		return nil, quote.Unavailable
	}
	profile := o.Profiles[0]
	rule, ok := rules[profile.ID]
	if !ok || rule.ForecastMinor != 0 || profile.ID != t.Rates.Model || profile.Placement == "shared" || len(profile.Limits) != 4 {
		return nil, quote.Unavailable
	}
	for _, k := range []string{"calls", "inputTokens", "outputTokens", "maxOutputTokens"} {
		v := profile.Limits[k]
		if v.Min <= 0 || v.Min != v.Max || v.Min != v.Preset {
			return nil, quote.Unavailable
		}
	}
	v := cost.Tokens{Input: profile.Limits["inputTokens"].Preset, Output: profile.Limits["outputTokens"].Preset}
	limit := profile.Limits["maxOutputTokens"].Preset
	if limit < v.Output || limit > 1000000 {
		return nil, quote.Unavailable
	}
	n, err := t.Rates.ForecastMinor(p.Book, v, profile.Limits["calls"].Preset)
	if err != nil {
		return nil, err
	}
	rule.ForecastMinor = n
	return map[string]quote.Pricing{profile.ID: rule}, nil
}

type TokenTrial struct {
	Estimate cost.TokenEstimate
	Actor    string
	Receipt  *cost.TokenUsage
	Settled  *time.Time
}

type TokenRequest struct {
	Call     string `json:"call"`
	Revision string `json:"revision"`
	Input    int64  `json:"input"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
}
type tokenContract struct {
	TokenStudy
	key, terms string
	trial      quote.Trial
	rule       quote.Pricing
}

func (s Service) tokenContract(ctx context.Context, g Grant, name string, finance bool) (tokenContract, error) {
	t, ok := s.Policy.Tokens[name]
	if !ok || finance && !g.Finance {
		return tokenContract{}, Denied
	}
	if !finance {
		for _, m := range t.Rates.Keys() {
			if !slices.Contains(g.Collect, m) {
				return tokenContract{}, Denied
			}
		}
	}
	r, err := s.DB.Lookup(ctx, t.Buyer, t.Quote)
	if err != nil {
		return tokenContract{}, err
	}
	q := r.Trial
	if r.Confirmed == nil || q.Buyer != t.Buyer || q.ID != t.Quote || q.Result.TotalMinor == nil || q.Result.Profile != t.Rates.Model {
		return tokenContract{}, quote.Stale
	}
	for _, raw := range s.Policy.Offers {
		if raw.Product != name {
			continue
		}
		rules, err := s.Policy.tokenPrices(raw)
		if err != nil {
			return tokenContract{}, err
		}
		o, err := raw.WithPricing(rules)
		if err != nil {
			return tokenContract{}, err
		}
		if err = q.Verify(o, t.Buyer, q.Result.Fingerprint, *r.Confirmed); err != nil {
			return tokenContract{}, err
		}
		rule := rules[q.Result.Profile]
		// Re-provisioning a budget never opens a fresh call allowance. The
		// policy digest is checked separately against the registered contract.
		binding := digest([]string{t.Product, t.Buyer, t.Quote})
		terms := digest([]any{t, s.Policy.Book.Period, s.Policy.Book.Version, q.Result.Fingerprint, r.Confirmed.UTC(), rule})
		return tokenContract{t, binding, terms, q, rule}, nil
	}
	return tokenContract{}, Missing
}

func (s Service) EstimateTokens(ctx context.Context, g Grant, name string, v TokenRequest) (cost.TokenEstimate, error) {
	c, err := s.tokenContract(ctx, g, name, false)
	if err != nil {
		return cost.TokenEstimate{}, err
	}
	now := s.Now().UTC().Truncate(time.Microsecond)
	if !now.Before(c.trial.Expires) || v.Revision != c.trial.Result.Fingerprint || v.Provider != c.Rates.Provider || v.Model != c.Rates.Model {
		return cost.TokenEstimate{}, quote.Stale
	}
	if !cost.ValidTokenID(v.Call) || now.Format("2006-01") != s.Policy.Book.Period {
		return cost.TokenEstimate{}, cost.Invalid
	}
	plan := c.trial.Result.Selection
	expected := cost.Tokens{Input: v.Input, Output: plan["outputTokens"]}
	_, expense, err := c.Rates.Price(s.Policy.Book, expected)
	if err != nil {
		return cost.TokenEstimate{}, err
	}
	e := cost.TokenEstimate{Center: c.Rates.Center, Period: s.Policy.Book.Period, Terms: c.terms, Call: v.Call, Revision: v.Revision, Binding: c.key, Provider: v.Provider, Model: v.Model, Expected: expected, Limit: plan["maxOutputTokens"], EstimatedNano: expense, Currency: s.Policy.Book.Currency, At: now}
	err = s.DB.Reserve(ctx, TokenTrial{Estimate: e, Actor: digest([]string{g.Account, g.Principal})}, plan["calls"])
	if err != nil {
		return cost.TokenEstimate{}, err
	}
	return e, nil
}

func (s Service) RecordTokens(ctx context.Context, g Grant, name string, u cost.TokenUsage) error {
	c, err := s.tokenContract(ctx, g, name, false)
	if err != nil {
		return err
	}
	if !cost.ValidTokenID(u.Call) {
		return cost.Invalid
	}
	rows, err := s.DB.TokenCalls(ctx, c.key, u.Call)
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return Missing
	}
	row := rows[0]
	if row.Estimate.Terms != c.terms {
		return quote.Stale
	}
	if row.Actor != digest([]string{g.Account, g.Principal}) {
		return Denied
	}
	if row.Receipt != nil {
		if *row.Receipt != u {
			return cost.Conflict
		}
		return nil
	}
	at := s.Now().UTC().Truncate(time.Microsecond)
	facts, _, err := c.Rates.Measure(s.Policy.Book, row.Estimate, u, at)
	if err != nil {
		return err
	}
	row.Receipt = &u
	row.Settled = &at
	return s.DB.Settle(ctx, row, facts)
}

type TokenReport struct {
	Incomplete    bool                 `json:"incomplete"`
	DeltaNano     int64                `json:"deltaNano"`
	DeltaBPS      *int64               `json:"deltaBps,omitempty"`
	Product       string               `json:"product"`
	Currency      string               `json:"currency"`
	RateVersion   string               `json:"rateVersion"`
	Allowance     int64                `json:"allowance"`
	MonthlyMinor  int64                `json:"monthlyMinor"`
	Calls         []cost.TokenVariance `json:"calls"`
	Pending       []cost.TokenEstimate `json:"pending,omitempty"`
	EstimatedNano int64                `json:"estimatedNano"`
	CostNano      int64                `json:"costNano"`
	RevenueNano   int64                `json:"revenueNano"`
	GrossNano     int64                `json:"grossNano"`
	GrossBPS      *int64               `json:"grossBps,omitempty"`
	Pricing       *quote.Assessment    `json:"pricing,omitempty"`
}

func (s Service) TokenMargin(ctx context.Context, g Grant, name string) (TokenReport, error) {
	c, err := s.tokenContract(ctx, g, name, true)
	if err != nil {
		return TokenReport{}, err
	}
	rows, err := s.DB.TokenCalls(ctx, c.key, "")
	if err != nil {
		return TokenReport{}, err
	}
	if len(rows) == 0 {
		return TokenReport{}, cost.Incomplete
	}
	b := s.Policy.Book
	out := TokenReport{Product: name, Currency: b.Currency, RateVersion: c.trial.Basis.RateVersion, MonthlyMinor: *c.trial.Result.TotalMinor, Allowance: c.trial.Result.Selection["calls"]}
	for _, r := range rows {
		e := r.Estimate
		if e.Terms != c.terms || e.Binding != c.key || e.Revision != c.trial.Result.Fingerprint {
			return TokenReport{}, cost.Conflict
		}
		if r.Receipt == nil || r.Settled == nil {
			out.Pending = append(out.Pending, e)
			continue
		}
		_, n, err := c.Rates.Measure(b, e, *r.Receipt, *r.Settled)
		if err != nil {
			return TokenReport{}, err
		}
		line, err := cost.CompareTokens(e, *r.Receipt, n)
		if err != nil {
			return TokenReport{}, err
		}
		if n > math.MaxInt64-out.CostNano || e.EstimatedNano > math.MaxInt64-out.EstimatedNano {
			return TokenReport{}, cost.Overflow
		}
		out.EstimatedNano += e.EstimatedNano
		out.CostNano += n
		out.Calls = append(out.Calls, line)
	}
	if out.EstimatedNano > 0 {
		out.DeltaNano = out.CostNano - out.EstimatedNano
		delta, err := cost.EstimateErrorBPS(out.EstimatedNano, out.CostNano)
		if err != nil {
			return TokenReport{}, err
		}
		out.DeltaBPS = &delta
	}
	// Never publish a gross margin while any dispatch is unresolved.
	if len(out.Pending) > 0 {
		out.Incomplete = true
		return out, nil
	}
	count := int64(len(out.Calls))
	m, err := cost.TokenMargin(out.MonthlyMinor, out.Allowance, count, out.CostNano)
	if err != nil {
		return TokenReport{}, err
	}
	out.RevenueNano, out.GrossNano, out.GrossBPS = m.RevenueNano, m.GrossNano, m.GrossBPS
	result, err := c.rule.AssessVolume(out.MonthlyMinor, out.CostNano, count, out.Allowance)
	if err != nil {
		return TokenReport{}, err
	}
	out.Pricing = &result
	return out, nil
}
