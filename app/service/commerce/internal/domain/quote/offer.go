// Package quote evaluates jointly qualified configurations and produces
// reproducible trial quotes. It never consumes vendor bills or credentials.
package quote

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"regexp"
	"slices"
	"time"
)

var (
	Invalid     = errors.New("invalid_requirement")
	Outside     = errors.New("outside_joint_evidence")
	Unavailable = errors.New("offer_unavailable")
	Overflow    = errors.New("amount_out_of_range")
	Stale       = errors.New("selection_changed")
	key         = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$")
)

type Values map[string]int64

// A declared zero (for example, disabled export) differs from a missing value.
func (v *Values) UnmarshalJSON(data []byte) error {
	var raw map[string]*int64
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return Invalid
	}
	values := Values{}
	for k, n := range raw {
		if n == nil {
			return Invalid
		}
		values[k] = *n
	}
	*v = values
	return nil
}

// Every value on this lattice must have been qualified together with every
// other dimension of the same profile. Distinct profiles are never unioned.
type Limit struct {
	Min    int64 `json:"min"`
	Max    int64 `json:"max"`
	Step   int64 `json:"step"`
	Preset int64 `json:"preset"`
}

type Profile struct {
	Tier         string           `json:"tier,omitempty"`
	Placement    string           `json:"placement,omitempty"`
	MinimumMinor int64            `json:"minimumMinor,omitempty"`
	ID           string           `json:"id"`
	Evidence     string           `json:"evidence"`
	Limits       map[string]Limit `json:"limits"`
}

type Dimension struct {
	ID         string `json:"id"`
	Unit       string `json:"unit"`
	PriceMinor *int64 `json:"priceMinor,omitempty"`
}
type Order struct {
	Smaller string `json:"smaller"`
	Larger  string `json:"larger"`
}
type Estimate struct {
	ID      string   `json:"id"`
	Factors []string `json:"factors"`
	Unit    string   `json:"unit"`
}

type Offer struct {
	PricingVersion string      `json:"pricingVersion,omitempty"`
	Product        string      `json:"product"`
	Revision       string      `json:"revision"`
	Seller         string      `json:"seller"`
	Region         string      `json:"region"`
	Isolation      string      `json:"isolation"`
	Terms          string      `json:"terms"`
	Approval       string      `json:"approval"`
	RateVersion    string      `json:"rateVersion"`
	Currency       string      `json:"currency"`
	From           time.Time   `json:"from"`
	Until          time.Time   `json:"until"`
	DiscountBPS    int64       `json:"discountBps"`
	Dimensions     []Dimension `json:"dimensions"`
	Profiles       []Profile   `json:"profiles"`
	Orders         []Order     `json:"orders"`
	Estimates      []Estimate  `json:"estimates"`
}

func (o Offer) Valid() bool {
	for _, id := range []string{o.Product, o.Seller, o.Revision, o.Region, o.Isolation, o.Terms, o.Approval, o.RateVersion} {
		if !key.MatchString(id) {
			return false
		}
	}
	if !slices.Contains([]string{"CNY", "USD", "EUR"}, o.Currency) || o.From.IsZero() || !o.Until.After(o.From) || o.DiscountBPS < 0 || o.DiscountBPS > 10000 ||
		len(o.Dimensions) == 0 || len(o.Dimensions) > 32 || len(o.Profiles) == 0 || len(o.Profiles) > 32 {
		return false
	}
	if o.PricingVersion != "" && !key.MatchString(o.PricingVersion) {
		return false
	}
	dims := map[string]bool{}
	for _, d := range o.Dimensions {
		if !key.MatchString(d.ID) || d.ID == "revision" || d.ID == "tier" || !key.MatchString(d.Unit) || dims[d.ID] || d.PriceMinor != nil && *d.PriceMinor < 0 {
			return false
		}
		dims[d.ID] = true
	}
	for _, r := range o.Orders {
		if !dims[r.Smaller] || !dims[r.Larger] || r.Smaller == r.Larger {
			return false
		}
	}
	est := map[string]bool{}
	for _, e := range o.Estimates {
		if !key.MatchString(e.ID) || !key.MatchString(e.Unit) || est[e.ID] || len(e.Factors) == 0 || len(e.Factors) > 8 {
			return false
		}
		est[e.ID] = true
		for _, f := range e.Factors {
			if !dims[f] {
				return false
			}
		}
	}
	ids := map[string]bool{}
	for _, p := range o.Profiles {
		if o.PricingVersion != "" && p.MinimumMinor <= 0 || p.MinimumMinor < 0 || p.Tier != "" && !key.MatchString(p.Tier) || p.Placement != "" && p.Placement != "shared" && p.Placement != "dedicated" {
			return false
		}
		if !key.MatchString(p.ID) || ids[p.ID] || !key.MatchString(p.Evidence) || len(p.Limits) != len(dims) {
			return false
		}
		ids[p.ID] = true
		preset := Values{}
		for k, l := range p.Limits {
			if !dims[k] || l.Min < 0 || l.Max < l.Min || l.Step <= 0 || (l.Max-l.Min)%l.Step != 0 || !l.contains(l.Preset) {
				return false
			}
			preset[k] = l.Preset
		}
		if !o.ordered(preset) {
			return false
		}
	}
	return true
}

func (l Limit) contains(n int64) bool { return l.Min <= n && n <= l.Max && (n-l.Min)%l.Step == 0 }
func (o Offer) ordered(v Values) bool {
	for _, r := range o.Orders {
		if v[r.Smaller] > v[r.Larger] {
			return false
		}
	}
	return true
}

type Request struct {
	Product   string `json:"product"`
	Revision  string `json:"revision"`
	Region    string `json:"region"`
	Isolation string `json:"isolation"`
	Currency  string `json:"currency"`
	Needs     Values `json:"needs"`
	// recommend rounds up to the nearest supported joint configuration.
	// preset and custom require the buyer to choose an explicit profile.
	Mode        string `json:"mode"`
	Profile     string `json:"profile,omitempty"`
	Selection   Values `json:"selection,omitempty"`
	BudgetMinor *int64 `json:"budgetMinor,omitempty"`
}

type Line struct {
	Dimension     string `json:"dimension"`
	Unit          string `json:"unit"`
	Quantity      int64  `json:"quantity"`
	PriceMinor    int64  `json:"priceMinor"`
	DiscountMinor int64  `json:"discountMinor"`
	NetMinor      int64  `json:"netMinor"`
}

type Candidate struct {
	AdjustmentMinor  int64  `json:"adjustmentMinor,omitempty"`
	Profile          string `json:"profile"`
	Evidence         string `json:"evidence"`
	Selection        Values `json:"selection"`
	Estimates        Values `json:"estimates"`
	Lines            []Line `json:"lines,omitempty"`
	TotalMinor       *int64 `json:"totalMinor,omitempty"`
	BudgetDeltaMinor *int64 `json:"budgetDeltaMinor,omitempty"`
	Blocker          string `json:"blocker,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
}

func (o Offer) Evaluate(r Request, now time.Time) ([]Candidate, error) {
	if !o.Valid() || o.Product != r.Product || o.Region != r.Region || o.Isolation != r.Isolation || o.Revision != r.Revision || o.Currency != r.Currency || now.Before(o.From) || !now.Before(o.Until) {
		return nil, Unavailable
	}
	if len(r.Needs) != len(o.Dimensions) || !o.ordered(r.Needs) || r.BudgetMinor != nil && *r.BudgetMinor < 0 {
		return nil, Invalid
	}
	switch r.Mode {
	case "recommend":
		if r.Profile != "" || r.Selection != nil {
			return nil, Invalid
		}
	case "preset":
		if r.Profile == "" || r.Selection != nil {
			return nil, Invalid
		}
	case "custom":
		if r.Profile == "" || len(r.Selection) != len(r.Needs) {
			return nil, Invalid
		}
	default:
		return nil, Invalid
	}
	for _, d := range o.Dimensions {
		if n, ok := r.Needs[d.ID]; !ok || n < 0 {
			return nil, Invalid
		}
		if r.Mode == "custom" {
			if _, ok := r.Selection[d.ID]; !ok {
				return nil, Invalid
			}
		}
	}
	var candidates []Candidate
	for _, p := range o.Profiles {
		if r.Profile != "" && p.ID != r.Profile {
			continue
		}
		v, ok := o.selectValues(p, r)
		if !ok {
			continue
		}
		c := Candidate{Profile: p.ID, Evidence: p.Evidence, Selection: v, Estimates: Values{}}
		for _, e := range o.Estimates {
			n := int64(1)
			for _, k := range e.Factors {
				if v[k] > 0 && n > math.MaxInt64/v[k] {
					return nil, Overflow
				}
				n *= v[k]
			}
			c.Estimates[e.ID] = n
		}
		if err := o.price(&c, r, p.MinimumMinor); err != nil {
			return nil, err
		}
		candidates = append(candidates, c)
	}
	if len(candidates) == 0 {
		return nil, Outside
	}
	slices.SortStableFunc(candidates, func(a, b Candidate) int {
		if a.TotalMinor == nil || b.TotalMinor == nil {
			return 0
		}
		if *a.TotalMinor < *b.TotalMinor {
			return -1
		}
		if *a.TotalMinor > *b.TotalMinor {
			return 1
		}
		return 0
	})
	return candidates, nil
}

func (o Offer) selectValues(p Profile, r Request) (Values, bool) {
	v := Values{}
	for k, l := range p.Limits {
		n := l.Preset
		switch r.Mode {
		case "custom":
			n = r.Selection[k]
		case "recommend":
			if r.Needs[k] > l.Max {
				return nil, false
			}
			n = l.roundUp(r.Needs[k])
		}
		if !l.contains(n) || n < r.Needs[k] {
			return nil, false
		}
		v[k] = n
	}
	if r.Mode == "recommend" {
		// Raising one dimension can raise another. Never silently adjust a custom selection.
		for range len(v) {
			if o.ordered(v) {
				break
			}
			for _, rule := range o.Orders {
				if a := v[rule.Smaller]; a > v[rule.Larger] {
					l := p.Limits[rule.Larger]
					if a > l.Max {
						return nil, false
					}
					v[rule.Larger] = l.roundUp(a)
				}
			}
		}
	}
	return v, o.ordered(v)
}

func (l Limit) roundUp(n int64) int64 {
	if n <= l.Min {
		return l.Min
	}
	return l.Min + (1+(n-l.Min-1)/l.Step)*l.Step
}

// Prices are monthly trial commitments before tax. Round the discount on
// each line to the nearest minor unit, ties up. Do not round the total twice.
func (o Offer) price(c *Candidate, r Request, minimum int64) error {
	total := int64(0)
	for _, d := range o.Dimensions {
		if d.PriceMinor == nil {
			c.Blocker = "missing_price"
			c.Lines = nil
			return nil
		}
		q, price := c.Selection[d.ID], *d.PriceMinor
		if q != 0 && price > math.MaxInt64/q {
			return Overflow
		}
		gross := q * price
		b := new(big.Int).Mul(big.NewInt(gross), big.NewInt(o.DiscountBPS))
		discount := b.Add(b, big.NewInt(5000)).Quo(b, big.NewInt(10000)).Int64()
		net := gross - discount
		if net > math.MaxInt64-total {
			return Overflow
		}
		total += net
		c.Lines = append(c.Lines, Line{d.ID, d.Unit, q, price, discount, net})
	}
	if total < minimum {
		c.AdjustmentMinor = minimum - total
		total = minimum
	}
	c.TotalMinor = &total
	if r.BudgetMinor != nil {
		delta := total - *r.BudgetMinor
		c.BudgetDeltaMinor = &delta
	}
	c.Fingerprint = digest(o.formula(), o, r, c)
	return nil
}

func (o Offer) formula() string {
	if o.PricingVersion != "" {
		return "monthly-pre-tax-protected-v1"
	}
	return "monthly-pre-tax-half-up-v1"
}

func digest(parts ...any) string {
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
