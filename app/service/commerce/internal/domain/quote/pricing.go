package quote

import (
	"math/big"
	"slices"
)

// Pricing is finance-only. Only the approved public floor enters the offer.
type Pricing struct {
	TargetBPS     int64 `json:"targetBps"`
	MinimumMinor  int64 `json:"minimumMinor"`
	BudgetMinor   int64 `json:"budgetMinor"`
	ForecastMinor int64 `json:"forecastMinor"`
}

type Assessment struct {
	TargetBPS                 int64 `json:"targetBps"`
	BudgetMinor               int64 `json:"budgetMinor"`
	ApprovedMinimumMinor      int64 `json:"approvedMinimumMinor"`
	EstimatedMonthlyCostMinor int64 `json:"estimatedMonthlyCostMinor"`
	RecommendedMinimumMinor   int64 `json:"recommendedMinimumMinor"`
	OverBudget                bool  `json:"overBudget"`
	BelowTarget               bool  `json:"belowTarget"`
}

func (p Pricing) valid() bool {
	return p.TargetBPS >= 0 && p.TargetBPS < 10000 && p.MinimumMinor >= 0 && p.BudgetMinor > 0 && p.ForecastMinor > 0
}

func ceiling(n, d *big.Int) (int64, error) {
	v, r := new(big.Int), new(big.Int)
	v.QuoRem(n, d, r)
	if r.Sign() > 0 {
		v.Add(v, big.NewInt(1))
	}
	if !v.IsInt64() {
		return 0, Overflow
	}
	return v.Int64(), nil
}

func (p Pricing) floor(n, d *big.Int) (int64, error) {
	v, err := ceiling(new(big.Int).Mul(n, big.NewInt(10000)), new(big.Int).Mul(d, big.NewInt(10000-p.TargetBPS)))
	if err != nil {
		return 0, err
	}
	return max(p.MinimumMinor, v), nil
}

// Apply before candidate ranking, issuance and confirmation. The forecast
// and thresholds are never embedded in the buyer's quotation snapshot.
func (o Offer) WithPricing(rules map[string]Pricing) (Offer, error) {
	if len(rules) == 0 && o.PricingVersion == "" {
		return o, nil
	}
	if o.PricingVersion == "" || len(rules) != len(o.Profiles) {
		return Offer{}, Unavailable
	}
	o.Profiles = slices.Clone(o.Profiles)
	for i, v := range o.Profiles {
		p, ok := rules[v.ID]
		// A protected profile publishes the computed floor. Accepting a
		// second floor here would let the buyer and finance see different
		// approved prices for the same revision.
		if !ok || !p.valid() || v.MinimumMinor != 0 {
			return Offer{}, Unavailable
		}
		minimum, err := p.floor(big.NewInt(p.ForecastMinor), big.NewInt(1))
		if err != nil {
			return Offer{}, err
		}
		o.Profiles[i].MinimumMinor = minimum
	}
	return o, nil
}

// Compare unrounded cost to both thresholds. An estimate based on an
// observed window never changes a confirmed price.
func (p Pricing) Assess(monthly, expenseNano, seconds, monthSeconds int64) (Assessment, error) {
	return p.AssessVolume(monthly, expenseNano, seconds, monthSeconds)
}

// AssessVolume applies the same protection to a sample of a monthly
// allowance, whether the measured unit is a second or a completed call.
func (p Pricing) AssessVolume(monthly, expenseNano, observed, allowance int64) (Assessment, error) {
	if observed > allowance {
		return Assessment{}, Invalid
	}
	return p.AssessBundle(monthly, expenseNano, observed, allowance)
}

// AssessBundle normalizes any positive quantity to the selling unit. Unlike
// a monthly allowance, a bundle may be sold more than once in a window.
func (p Pricing) AssessBundle(monthly, expenseNano, observed, allowance int64) (Assessment, error) {
	if !p.valid() || monthly < 0 || expenseNano < 0 || observed <= 0 || allowance <= 0 {
		return Assessment{}, Invalid
	}
	n := new(big.Int).Mul(big.NewInt(expenseNano), big.NewInt(allowance))
	d := new(big.Int).Mul(big.NewInt(observed), big.NewInt(10000000))
	estimated, err := ceiling(n, d)
	if err != nil {
		return Assessment{}, err
	}
	recommended, err := p.floor(n, d)
	if err != nil {
		return Assessment{}, err
	}
	approved, err := p.floor(big.NewInt(p.ForecastMinor), big.NewInt(1))
	if err != nil {
		return Assessment{}, err
	}
	over := n.Cmp(new(big.Int).Mul(d, big.NewInt(p.BudgetMinor))) > 0
	expected := new(big.Int).Mul(d, big.NewInt(monthly))
	below := new(big.Int).Mul(n, big.NewInt(10000)).Cmp(expected.Mul(expected, big.NewInt(10000-p.TargetBPS))) > 0
	return Assessment{p.TargetBPS, p.BudgetMinor, approved, estimated, recommended, over, below}, nil
}

// SettleBundle values only confirmed units at the locked bundle price.
// An idle reservation still carries expenses, but has no unit margin.
func (p Pricing) SettleBundle(price, expenseNano, delivered, bundle int64) (int64, Assessment, error) {
	if !p.valid() || price < 0 || expenseNano < 0 || delivered < 0 || bundle <= 0 || delivered > 0 && price == 0 {
		return 0, Assessment{}, Invalid
	}
	if delivered == 0 {
		var cost int64
		if expenseNano > 0 {
			cost = (expenseNano-1)/10000000 + 1
		}
		return 0, Assessment{TargetBPS: p.TargetBPS, BudgetMinor: p.BudgetMinor, ApprovedMinimumMinor: price, EstimatedMonthlyCostMinor: cost, OverBudget: cost > p.BudgetMinor, BelowTarget: expenseNano > 0}, nil
	}
	assessment, e := p.AssessBundle(price, expenseNano, delivered, bundle)
	if e != nil {
		return 0, Assessment{}, e
	}
	amount := new(big.Int).Mul(big.NewInt(price), big.NewInt(10000000))
	amount.Mul(amount, big.NewInt(delivered))
	remainder := new(big.Int)
	amount.QuoRem(amount, big.NewInt(bundle), remainder)
	if remainder.Sign() != 0 {
		return 0, Assessment{}, Invalid
	}
	if !amount.IsInt64() {
		return 0, Assessment{}, Overflow
	}
	assessment.ApprovedMinimumMinor = price
	return amount.Int64(), assessment, nil
}

func (o Offer) Profile(id string) Profile {
	for _, p := range o.Profiles {
		if p.ID == id {
			return p
		}
	}
	return Profile{}
}
