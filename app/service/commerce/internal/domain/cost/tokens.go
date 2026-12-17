package cost

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/big"
	"time"
)

const TokenSource = "model-usage"

// Input includes the cached subset. A missing cache rate means that the
// provider charges all input at the same rate, not that cached input is free.
type Tokens struct {
	Input  int64 `json:"input"`
	Cached int64 `json:"cached"`
	Output int64 `json:"output"`
}

type TokenRates struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Center   string `json:"center"`
	Input    string `json:"input"`
	Output   string `json:"output"`
	Cached   string `json:"cached,omitempty"`
}

func (t TokenRates) Keys() []string {
	keys := []string{t.Input, t.Output}
	if t.Cached != "" {
		keys = append(keys, t.Cached)
	}
	return keys
}

func (t TokenRates) Valid(b Book, product, version string) bool {
	if !id.MatchString(t.Model) || !id.MatchString(t.Provider) || b.Centers[t.Center].Account == "" {
		return false
	}
	a := b.Meters[t.Input]
	start, err := time.Parse("2006-01", b.Period)
	if err != nil {
		return false
	}
	for i, k := range t.Keys() {
		m := b.Meters[k]
		if m.Source != TokenSource || m.Account != b.Centers[t.Center].Account || m.Product != product || m.Resource != a.Resource || m.Environment != a.Environment || m.Unit != [3]string{"input-token", "output-token", "cached-input-token"}[i] || m.Rate == nil || m.Rate.Version != version || m.Rate.Block != 1000000 || m.Rate.Minor <= 0 {
			return false
		}
		assigned := b.allocate(Fact{Meter: k, From: start, Until: start.AddDate(0, 1, 0)}, 1)
		if len(assigned) != 1 || assigned[t.Center] != 1 {
			return false
		}
	}
	return true
}

func (t TokenRates) Price(b Book, v Tokens) ([]Charge, int64, error) {
	if v.Input <= 0 || v.Input > 1000000 || v.Output < 0 || v.Output > 1000000 || v.Cached < 0 || v.Cached > v.Input {
		return nil, 0, Invalid
	}
	quantities := [3]int64{v.Input, v.Output, v.Cached}
	if t.Cached != "" {
		quantities[0] -= v.Cached
	}
	var lines []Charge
	var sum int64
	for i, k := range t.Keys() {
		m := b.Meters[k]
		if m.Rate == nil || m.Source != TokenSource {
			return nil, 0, Incomplete
		}
		amount, err := m.Rate.Nano(quantities[i])
		if err != nil || amount > math.MaxInt64-sum {
			return nil, 0, Overflow
		}
		sum += amount
		lines = append(lines, Charge{Service: t.Model, Meter: k, Unit: m.Unit, Quantity: quantities[i], Nano: amount, Rate: *m.Rate})
	}
	return lines, sum, nil
}

// ForecastMinor is rounded up only after multiplying the per-call cost
// by the quoted monthly volume. Single requests often cost less than a cent.
func (t TokenRates) ForecastMinor(b Book, v Tokens, calls int64) (int64, error) {
	if calls <= 0 || calls > 1000000000 {
		return 0, Invalid
	}
	_, n, err := t.Price(b, v)
	if err != nil {
		return 0, err
	}
	if n <= 0 || n > (math.MaxInt64-nanoPerMinor+1)/calls {
		return 0, Overflow
	}
	return (n*calls + nanoPerMinor - 1) / nanoPerMinor, nil
}

type TokenEstimate struct {
	Period        string    `json:"period"`
	Center        string    `json:"center"`
	Terms         string    `json:"terms"`
	Call          string    `json:"call"`
	Binding       string    `json:"binding"`
	Revision      string    `json:"revision"`
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	Expected      Tokens    `json:"expected"`
	Limit         int64     `json:"limit"`
	EstimatedNano int64     `json:"estimatedNano"`
	Currency      string    `json:"currency"`
	At            time.Time `json:"at"`
}

type TokenUsage struct {
	Call     string `json:"call"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Receipt  string `json:"receipt"`
	Usage    Tokens `json:"usage"`
	Total    int64  `json:"total"`
}

func ValidTokenID(v string) bool { return id.MatchString(v) }

func (t TokenRates) Measure(b Book, e TokenEstimate, u TokenUsage, at time.Time) ([]Fact, int64, error) {
	if e.Call != u.Call || !id.MatchString(u.Call) || !id.MatchString(u.Receipt) || e.Provider != t.Provider || u.Provider != t.Provider || e.Model != t.Model || u.Model != t.Model ||
		u.Usage.Output > e.Limit || u.Total != u.Usage.Input+u.Usage.Output || e.Currency != b.Currency {
		return nil, 0, Invalid
	}
	lines, total, err := t.Price(b, u.Usage)
	if err != nil {
		return nil, 0, err
	}
	facts := make([]Fact, 0, len(lines))
	for _, line := range lines {
		m := b.Meters[line.Meter]
		// A provider receipt can never be reassigned to a different buyer,
		// plan, month or meter alias.
		h := sha256.Sum256([]byte(t.Provider + "\x00" + u.Receipt + "\x00" + m.Unit))
		f := Fact{Source: TokenSource, ID: hex.EncodeToString(h[:]), Account: m.Account, Resource: m.Resource, Meter: line.Meter, Unit: m.Unit, From: e.At, Until: at, Quantity: line.Quantity}
		if err = b.Check(f, at); err != nil {
			return nil, 0, err
		}
		if b.allocate(f, 1)[t.Center] != 1 {
			return nil, 0, Incomplete
		}
		facts = append(facts, f)
	}
	return facts, total, nil
}

type TokenVariance struct {
	Estimate  TokenEstimate `json:"estimate"`
	Receipt   TokenUsage    `json:"receipt"`
	CostNano  int64         `json:"costNano"`
	DeltaNano int64         `json:"deltaNano"`
	DeltaBPS  int64         `json:"deltaBps"`
}

func EstimateErrorBPS(estimate, actual int64) (int64, error) {
	if estimate <= 0 || actual < 0 {
		return 0, Invalid
	}
	return rounded(new(big.Int).Mul(big.NewInt(actual-estimate), big.NewInt(10000)), estimate)
}

func CompareTokens(e TokenEstimate, u TokenUsage, actual int64) (TokenVariance, error) {
	bps, err := EstimateErrorBPS(e.EstimatedNano, actual)
	if err != nil {
		return TokenVariance{}, err
	}
	return TokenVariance{e, u, actual, actual - e.EstimatedNano, bps}, nil
}

// Token revenue follows completed calls, not how fast the probe runs.
func TokenMargin(monthly, capacity, count, amount int64) (Margin, error) {
	if capacity <= 0 || count <= 0 || count > capacity || monthly < 0 || amount < 0 {
		return Margin{}, Invalid
	}
	revenue := new(big.Int).Mul(big.NewInt(monthly), big.NewInt(nanoPerMinor))
	n, err := rounded(revenue.Mul(revenue, big.NewInt(count)), capacity)
	if err != nil {
		return Margin{}, err
	}
	return (Margin{MonthlyMinor: monthly, RevenueNano: n, CostNano: amount}).finish()
}
