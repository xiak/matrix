package usecase

import (
	"encoding/hex"
	"math/big"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// The route is the product-approved binding of sites, pools, workspace,
// subscription, stream and index. The rate card stays with finance.
type MigrationTerms struct {
	Route        string               `json:"route"`
	Currency     string               `json:"currency"`
	TargetBPS    int64                `json:"targetBps"`
	BudgetMinor  int64                `json:"budgetMinor"`
	MinimumMinor int64                `json:"minimumMinor"`
	Tariff       cost.MigrationTariff `json:"tariff"`
	Plan         []cost.SiteUsage     `json:"plan"`
}
type MigrationStatement struct {
	Basis       string              `json:"basis"`
	Estimate    cost.MigrationCost  `json:"estimate"`
	Actual      *cost.MigrationCost `json:"actual,omitempty"`
	Currency    string              `json:"currency"`
	QuoteMinor  int64               `json:"quoteMinor"`
	GrossNano   int64               `json:"grossNano"`
	GrossBPS    int64               `json:"grossBps"`
	TargetBPS   int64               `json:"targetBps"`
	BelowTarget bool                `json:"belowTarget"`
	OverBudget  bool                `json:"overBudget"`
}
type MigrationReceipt struct {
	Basis string           `json:"basis"`
	Sites []cost.SiteUsage `json:"sites"`
}

func (t MigrationTerms) Account(r *MigrationReceipt) (MigrationStatement, error) {
	var empty MigrationStatement
	if id, err := hex.DecodeString(t.Route); err != nil || len(id) != 32 || len(t.Currency) != 3 || t.TargetBPS < 0 || t.TargetBPS >= 10000 {
		return empty, cost.Invalid
	}
	estimate, err := t.Tariff.Measure(t.Route, t.Plan)
	if err != nil {
		return empty, err
	}
	rule := quote.Pricing{TargetBPS: t.TargetBPS, MinimumMinor: t.MinimumMinor, BudgetMinor: t.BudgetMinor, ForecastMinor: 1 + (estimate.Total-1)/10000000}
	initial, err := rule.AssessVolume(0, estimate.Total, 1, 1)
	if err != nil {
		return empty, err
	}
	m := MigrationStatement{Basis: digest(t), Estimate: estimate, Currency: t.Currency, QuoteMinor: initial.ApprovedMinimumMinor, TargetBPS: t.TargetBPS}
	expense := estimate.Total
	if r != nil {
		if r.Basis != m.Basis || len(r.Sites) != len(t.Plan) {
			return empty, cost.Conflict
		}
		for i, plan := range t.Plan {
			site := r.Sites[i]
			if len(site.Warm) != len(plan.Warm) {
				return empty, cost.Incomplete
			}
			for key, u := range plan.Warm {
				if site.Warm[key].Running <= 0 || u.Storage > 0 && site.Warm[key].Storage <= 0 {
					return empty, cost.Incomplete
				}
			}
			for key, u := range plan.Active {
				if u.Storage > 0 && site.Active[key].Storage <= 0 {
					return empty, cost.Incomplete
				}
			}
		}
		actual, e := t.Tariff.Measure(t.Route, r.Sites)
		if e != nil {
			return empty, e
		}
		m.Actual = &actual
		expense = actual.Total
	}
	revenue := new(big.Int).Mul(big.NewInt(m.QuoteMinor), big.NewInt(10000000))
	if !revenue.IsInt64() || revenue.Sign() <= 0 {
		return empty, cost.Overflow
	}
	m.GrossNano = revenue.Int64() - expense
	margin := new(big.Int).Div(new(big.Int).Mul(big.NewInt(m.GrossNano), big.NewInt(10000)), revenue)
	if !margin.IsInt64() {
		return empty, cost.Overflow
	}
	m.GrossBPS = margin.Int64()
	assessment, err := rule.AssessVolume(m.QuoteMinor, expense, 1, 1)
	if err != nil {
		return empty, err
	}
	m.OverBudget, m.BelowTarget = assessment.OverBudget, assessment.BelowTarget
	return m, nil
}
