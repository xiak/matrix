package cost

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"
)

const RuntimeSource = "runtime"

var Incomplete = errors.New("incomplete_window")

// Each dedicated resource has exactly one cumulative CPU counter and
// one running-time rate excluding CPU. Storage is optional and separate.
type ResourceMeters struct {
	Service string `json:"service"`
	CPU     string `json:"cpu"`
	Running string `json:"running"`
	Storage string `json:"storage,omitempty"`
}

type Scope struct {
	Center      string           `json:"center"`
	Product     string           `json:"product"`
	Environment string           `json:"environment"`
	Seconds     int64            `json:"seconds"`
	Resources   []ResourceMeters `json:"resources"`
}

func (m ResourceMeters) Keys() []string {
	keys := []string{m.CPU, m.Running}
	if m.Storage != "" {
		keys = append(keys, m.Storage)
	}
	return keys
}

func (s Scope) Valid(b Book) bool {
	c, ok := b.Centers[s.Center]
	if !ok || !id.MatchString(s.Product) || !id.MatchString(s.Environment) || s.Seconds < 10 || s.Seconds > 86400 || len(s.Resources) == 0 || len(s.Resources) > 32 {
		return false
	}
	used := map[string]bool{}
	for _, r := range s.Resources {
		resource := b.Meters[r.CPU].Resource
		if !id.MatchString(r.Service) || used[resource] {
			return false
		}
		used[resource] = true
		for i, k := range r.Keys() {
			m, ok := b.Meters[k]
			if !ok || m.Account != c.Account || m.Resource != resource || m.Source != RuntimeSource || m.Product != s.Product || m.Environment != s.Environment ||
				m.Unit != [3]string{"cpu-nanosecond", "instance-millisecond", "byte-millisecond"}[i] {
				return false
			}
		}
	}
	return true
}

// Identity commits to the resource, container, image and process start.
// Only the collecting host knows the native runtime identifiers.
type Reading struct {
	Identity string    `json:"identity"`
	Account  string    `json:"account"`
	Resource string    `json:"resource"`
	At       time.Time `json:"at"`
	CPU      *int64    `json:"cpuNanoseconds"`
	Bytes    *int64    `json:"bytes,omitempty"`
}
type Snapshot map[string]Reading
type Observation struct {
	Revision string    `json:"revision"`
	Start    time.Time `json:"start"`
	Before   Snapshot  `json:"before"`
	After    Snapshot  `json:"after"`
}
type Basis struct {
	Study    string  `json:"study"`
	Revision string  `json:"revision"`
	First    Reading `json:"first"`
	Last     Reading `json:"last"`
}

func (s Scope) Facts(b Book, study string, o Observation, now time.Time) ([]Fact, error) {
	if !s.Valid(b) || !id.MatchString(study) || len(o.Revision) != 64 || len(o.Before) != len(s.Resources) || len(o.After) != len(s.Resources) {
		return nil, Incomplete
	}
	start := o.Start.UTC()
	duration := time.Duration(s.Seconds) * time.Second
	end := start.Add(duration)
	if end.After(now) || start.Nanosecond()%1000 != 0 {
		return nil, Invalid
	}
	var facts []Fact
	identities := make(map[string]bool, len(s.Resources))
	for _, r := range s.Resources {
		m := b.Meters[r.CPU]
		first, last := o.Before[m.Resource], o.After[m.Resource]
		first.At, last.At = first.At.UTC(), last.At.UTC()
		if first.Resource != m.Resource || last.Resource != m.Resource || first.Account != m.Account || last.Account != m.Account || first.Identity != last.Identity ||
			len(first.Identity) != 64 || first.CPU == nil || last.CPU == nil || *first.CPU < 0 || *last.CPU < *first.CPU ||
			first.At.After(start) || first.At.Before(start.Add(-time.Second)) || last.At.Before(end) || last.At.After(end.Add(time.Second)) || last.At.After(now) {
			return nil, Incomplete
		}
		if _, err := hex.DecodeString(first.Identity); err != nil || identities[first.Identity] || strings.ToLower(first.Identity) != first.Identity {
			return nil, Incomplete
		}
		identities[first.Identity] = true
		// Each pair brackets the same window. Correct for scrape jitter using
		// the observed duration and retain both raw endpoints for replay.
		cpu, err := scaled(*last.CPU-*first.CPU, int64(duration), int64(last.At.Sub(first.At)))
		if err != nil {
			return nil, err
		}
		qty := []int64{cpu, duration.Milliseconds()}
		if r.Storage != "" {
			if first.Bytes == nil || last.Bytes == nil || *first.Bytes <= 0 || *last.Bytes <= 0 {
				return nil, Incomplete
			}
			x, y := *first.Bytes, *last.Bytes
			if y > math.MaxInt64-x {
				return nil, Overflow
			}
			stored, err := scaled(x+y, duration.Milliseconds(), 2)
			if err != nil {
				return nil, err
			}
			qty = append(qty, stored)
		} else if first.Bytes != nil || last.Bytes != nil {
			return nil, Invalid
		}
		for i, k := range r.Keys() {
			meter := b.Meters[k]
			h := sha256.Sum256([]byte(b.Period + "\x00" + study + "\x00" + k))
			f := Fact{ID: hex.EncodeToString(h[:]), Account: m.Account, Resource: m.Resource, Meter: k, Unit: meter.Unit, Source: RuntimeSource,
				Quantity: qty[i], From: start, Until: end, Basis: &Basis{study, o.Revision, first, last}}
			if err := b.Check(f, now); err != nil {
				return nil, err
			}
			if meter.Rate == nil {
				return nil, Incomplete
			}
			if _, err := meter.Rate.Nano(f.Quantity); err != nil {
				return nil, err
			}
			if split := b.allocate(f, 1); len(split) != 1 || split[s.Center] != 1 {
				return nil, Incomplete
			}
			facts = append(facts, f)
		}
	}
	slices.SortFunc(facts, func(a, b Fact) int { return strings.Compare(a.Meter, b.Meter) })
	return facts, nil
}

func scaled(q, multiplier, block int64) (int64, error) {
	if q < 0 || multiplier < 0 || block <= 0 {
		return 0, Invalid
	}
	v := new(big.Int).Mul(big.NewInt(q), big.NewInt(multiplier))
	return rounded(v, block)
}
func rounded(v *big.Int, block int64) (int64, error) {
	negative := v.Sign() < 0
	v.Abs(v).Add(v, big.NewInt(block/2)).Quo(v, big.NewInt(block))
	if negative {
		v.Neg(v)
	}
	if !v.IsInt64() {
		return 0, Overflow
	}
	return v.Int64(), nil
}

// A short trial needs sub-cent precision. Each line is rounded once to
// billionths of one major currency unit; budget reports still use cents.
const nanoPerMinor = 10000000

func (r Rate) Nano(n int64) (int64, error) {
	if n < 0 || r.Minor <= 0 || r.Block <= 0 {
		return 0, Invalid
	}
	v := new(big.Int).Mul(big.NewInt(n), big.NewInt(r.Minor))
	return rounded(v.Mul(v, big.NewInt(nanoPerMinor)), r.Block)
}

type Charge struct {
	Service  string `json:"service"`
	Meter    string `json:"meter"`
	Unit     string `json:"unit"`
	Quantity int64  `json:"quantity"`
	Nano     int64  `json:"nano"`
	Rate     Rate   `json:"rate"`
}
type Margin struct {
	Study        string    `json:"study"`
	Product      string    `json:"product"`
	Center       string    `json:"center"`
	Currency     string    `json:"currency"`
	BookVersion  string    `json:"bookVersion"`
	Revision     string    `json:"revision"`
	From         time.Time `json:"from"`
	Until        time.Time `json:"until"`
	MonthlyMinor int64     `json:"monthlyMinor"`
	MonthSeconds int64     `json:"monthSeconds"`
	Charges      []Charge  `json:"charges"`
	RevenueNano  int64     `json:"revenueNano"`
	CostNano     int64     `json:"costNano"`
	GrossNano    int64     `json:"grossNano"`
	GrossBPS     *int64    `json:"grossBps,omitempty"`
}

// Rebuild the entire observation before publishing a margin. Missing
// readings, shared costs or assignment gaps cannot imply a zero cost.
func (s Scope) Margin(b Book, study, revision string, monthly int64, all []Fact, now time.Time) (Margin, error) {
	if !s.Valid(b) || monthly < 0 {
		return Margin{}, Invalid
	}
	obs := Observation{Revision: revision, Before: Snapshot{}, After: Snapshot{}}
	found := map[string]Fact{}
	for _, f := range all {
		if f.Basis == nil || f.Basis.Study != study {
			continue
		}
		if f.Basis.Revision != revision || found[f.Meter].ID != "" {
			return Margin{}, Conflict
		}
		obs.Start = f.From
		obs.Before[f.Resource], obs.After[f.Resource] = f.Basis.First, f.Basis.Last
		found[f.Meter] = f
	}
	facts, err := s.Facts(b, study, obs, now)
	if err != nil {
		return Margin{}, err
	}
	if len(facts) != len(found) {
		return Margin{}, Incomplete
	}
	start, err := time.Parse("2006-01", b.Period)
	if err != nil {
		return Margin{}, Invalid
	}
	seconds := int64(start.AddDate(0, 1, 0).Sub(start) / time.Second)
	result := Margin{Study: study, Product: s.Product, Center: s.Center, Currency: b.Currency, BookVersion: b.Version, Revision: revision, From: facts[0].From, Until: facts[0].Until, MonthlyMinor: monthly, MonthSeconds: seconds}
	result.RevenueNano, err = scaled(monthly, s.Seconds*nanoPerMinor, seconds)
	if err != nil {
		return Margin{}, err
	}
	services := map[string]string{}
	for _, r := range s.Resources {
		for _, k := range r.Keys() {
			services[k] = r.Service
		}
	}
	for _, f := range facts {
		if !sameFact(f, found[f.Meter]) {
			return Margin{}, Conflict
		}
		rate := *b.Meters[f.Meter].Rate
		value, err := rate.Nano(f.Quantity)
		if err != nil || value > math.MaxInt64-result.CostNano {
			return Margin{}, Overflow
		}
		result.CostNano += value
		result.Charges = append(result.Charges, Charge{services[f.Meter], f.Meter, f.Unit, f.Quantity, value, rate})
	}
	return result.finish()
}

func (result Margin) finish() (Margin, error) {
	result.GrossNano = result.RevenueNano - result.CostNano
	result.GrossBPS = nil
	if result.RevenueNano > 0 {
		n, err := rounded(new(big.Int).Mul(big.NewInt(result.GrossNano), big.NewInt(10000)), result.RevenueNano)
		if err != nil {
			return Margin{}, err
		}
		result.GrossBPS = &n
	}
	return result, nil
}

// Attribute a single observed bill to confirmed subscriptions. Split each
// priced line only once. Never charge the sum of several copies of the pool.
func (m Margin) Allocate(weights, monthly map[string]int64) (map[string]Margin, error) {
	if len(monthly) != len(weights) || len(weights) == 0 || m.MonthSeconds <= 0 {
		return nil, Invalid
	}
	remaining := m.MonthlyMinor
	out := map[string]Margin{}
	for name, w := range weights {
		price, ok := monthly[name]
		if !ok || !id.MatchString(name) || w <= 0 || price < 0 || price > remaining {
			return nil, Invalid
		}
		remaining -= price
		v := m
		v.Charges = slices.Clone(m.Charges)
		v.CostNano = 0
		v.MonthlyMinor = price
		out[name] = v
	}
	if remaining != 0 {
		return nil, Invalid
	}
	// Preserve the independently rounded pool total even for sub-cent revenue.
	revenues := split(m.RevenueNano, positivePrices(monthly))
	if m.MonthlyMinor > 0 && revenues == nil {
		return nil, Invalid
	}
	expense := m.CostNano
	for i, c := range m.Charges {
		if c.Nano < 0 || c.Nano > expense {
			return nil, Invalid
		}
		expense -= c.Nano
		parts := split(c.Nano, weights)
		if parts == nil {
			return nil, Invalid
		}
		for name, part := range parts {
			v := out[name]
			v.Charges[i].Nano = part
			v.CostNano += part
			out[name] = v
		}
	}
	if expense != 0 {
		return nil, Invalid
	}
	for name, v := range out {
		v.RevenueNano = revenues[name]
		ready, err := v.finish()
		if err != nil {
			return nil, err
		}
		out[name] = ready
	}
	return out, nil
}

func positivePrices(prices map[string]int64) map[string]int64 {
	p := map[string]int64{}
	for k, n := range prices {
		if n > 0 {
			p[k] = n
		}
	}
	return p
}

// Comparison reconciles accepted prices in one common observation window.
// The monthly equivalent is an extrapolation, never a new ledger fact.
type Comparison struct {
	Currency              string    `json:"currency"`
	From                  time.Time `json:"from"`
	Until                 time.Time `json:"until"`
	MonthSeconds          int64     `json:"monthSeconds"`
	MonthlyMinor          int64     `json:"monthlyMinor"`
	MonthlyForecastNano   int64     `json:"monthlyForecastNano"`
	MonthlyEquivalentNano int64     `json:"monthlyEquivalentNano"`
	RevenueNano           int64     `json:"revenueNano"`
	ForecastNano          int64     `json:"forecastNano"`
	CostNano              int64     `json:"costNano"`
	DeltaNano             int64     `json:"deltaNano"`
	ForecastGrossNano     int64     `json:"forecastGrossNano"`
	GrossNano             int64     `json:"grossNano"`
	ForecastBPS           int64     `json:"forecastBps"`
	GrossBPS              int64     `json:"grossBps"`
	TargetBPS             int64     `json:"targetBps"`
	BelowTarget           bool      `json:"belowTarget"`
}

func CompareWindow(parts []Margin, price, forecast, target int64) (Comparison, error) {
	if price <= 0 {
		return Comparison{}, Invalid
	}
	return compareWindow(parts, &price, forecast, target)
}

// ComparePools aggregates one product across its approved studies. Parked
// ledgers have operating costs but no revenue and no subscriber allocation.
func ComparePools(parts []Margin, forecast, target int64) (Comparison, error) {
	return compareWindow(parts, nil, forecast, target)
}

func compareWindow(parts []Margin, price *int64, forecast, target int64) (Comparison, error) {
	if len(parts) == 0 || forecast <= 0 || target < 0 || target >= 10000 {
		return Comparison{}, Invalid
	}
	first := parts[0]
	out := Comparison{Currency: first.Currency, From: first.From, Until: first.Until, MonthSeconds: first.MonthSeconds, MonthlyForecastNano: forecast, TargetBPS: target}
	duration := out.Until.Sub(out.From)
	seconds := int64(duration / time.Second)
	if seconds <= 0 || duration%time.Second != 0 || seconds > out.MonthSeconds || out.Currency == "" {
		return Comparison{}, Invalid
	}
	seen := map[string]bool{}
	for _, m := range parts {
		key := m.Product
		if price == nil {
			if m.Product != first.Product || m.Study == "" {
				return Comparison{}, Incomplete
			}
			key = m.Study
		}
		if !m.From.Equal(out.From) || !m.Until.Equal(out.Until) || m.MonthSeconds != out.MonthSeconds || m.Currency != out.Currency || m.BookVersion != first.BookVersion || m.Product == "" || seen[key] {
			return Comparison{}, Incomplete
		}
		seen[key] = true
		if m.MonthlyMinor < 0 || m.CostNano < 0 || m.RevenueNano < 0 {
			return Comparison{}, Invalid
		}
		if m.MonthlyMinor > math.MaxInt64-out.MonthlyMinor || m.CostNano > math.MaxInt64-out.CostNano || m.RevenueNano > math.MaxInt64-out.RevenueNano {
			return Comparison{}, Overflow
		}
		out.MonthlyMinor += m.MonthlyMinor
		out.RevenueNano += m.RevenueNano
		out.CostNano += m.CostNano
	}
	if (price != nil && out.MonthlyMinor != *price) || out.RevenueNano == 0 {
		return Comparison{}, Incomplete
	}
	var err error
	out.ForecastNano, err = scaled(forecast, seconds, out.MonthSeconds)
	if err != nil {
		return Comparison{}, err
	}
	out.MonthlyEquivalentNano, err = scaled(out.CostNano, out.MonthSeconds, seconds)
	if err != nil {
		return Comparison{}, err
	}
	out.DeltaNano = out.CostNano - out.ForecastNano
	out.GrossNano = out.RevenueNano - out.CostNano
	out.ForecastGrossNano = out.RevenueNano - out.ForecastNano
	ratio := func(gross int64) (int64, error) {
		return rounded(new(big.Int).Mul(big.NewInt(gross), big.NewInt(10000)), out.RevenueNano)
	}
	out.ForecastBPS, err = ratio(out.ForecastGrossNano)
	if err != nil {
		return Comparison{}, err
	}
	out.GrossBPS, err = ratio(out.GrossNano)
	if err != nil {
		return Comparison{}, err
	}
	out.BelowTarget = new(big.Int).Mul(big.NewInt(out.GrossNano), big.NewInt(10000)).Cmp(new(big.Int).Mul(big.NewInt(out.RevenueNano), big.NewInt(target))) < 0
	return out, nil
}
