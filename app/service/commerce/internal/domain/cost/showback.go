// Package cost owns internal showback. It uses authorized resource facts
// and a period's approved rules, independently of the customer price book.
package cost

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"regexp"
	"slices"
	"time"
)

var (
	Invalid  = errors.New("invalid_accounting_basis")
	Conflict = errors.New("conflicting_measurement")
	Closed   = errors.New("period_closed")
	Overflow = errors.New("cost_out_of_range")
	id       = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
)

type Center struct {
	Account     string `json:"account"`
	Payer       string `json:"payer"`
	BudgetMinor int64  `json:"budgetMinor"`
}
type Rate struct {
	Version string `json:"version"`
	Block   int64  `json:"block"`
	Minor   int64  `json:"minor"`
}
type Meter struct {
	Source      string `json:"source"`
	Account     string `json:"account"`
	Resource    string `json:"resource"`
	Product     string `json:"product"`
	Environment string `json:"environment"`
	Unit        string `json:"unit"`
	Rate        *Rate  `json:"rate,omitempty"`
}
type Assignment struct {
	Meter   string           `json:"meter"`
	From    time.Time        `json:"from"`
	Until   time.Time        `json:"until"`
	Weights map[string]int64 `json:"weights"`
}
type Transfer struct {
	Approval string `json:"approval"`
	From     string `json:"from"`
	To       string `json:"to"`
	Minor    int64  `json:"minor"`
}
type Book struct {
	Period      string            `json:"period"`
	Currency    string            `json:"currency"`
	Version     string            `json:"version"`
	Centers     map[string]Center `json:"centers"`
	Meters      map[string]Meter  `json:"meters"`
	Assignments []Assignment      `json:"assignments"`
	Transfers   []Transfer        `json:"transfers"`
}

type Fact struct {
	Basis    *Basis    `json:"basis,omitempty"`
	Account  string    `json:"account"`
	Resource string    `json:"resource"`
	Source   string    `json:"source"`
	ID       string    `json:"id"`
	Meter    string    `json:"meter"`
	Unit     string    `json:"unit"`
	From     time.Time `json:"from"`
	Until    time.Time `json:"until"`
	Quantity int64     `json:"quantity"`
}

func (b Book) Valid() bool {
	start, err := time.Parse("2006-01", b.Period)
	if err != nil || !id.MatchString(b.Version) || !slices.Contains([]string{"CNY", "USD", "EUR"}, b.Currency) || len(b.Centers) == 0 || len(b.Meters) == 0 {
		return false
	}
	for k, c := range b.Centers {
		if !id.MatchString(k) || !id.MatchString(c.Account) || !id.MatchString(c.Payer) || c.BudgetMinor < 0 {
			return false
		}
	}
	seen := map[[3]string]bool{}
	for k, m := range b.Meters {
		for _, v := range []string{k, m.Source, m.Account, m.Resource, m.Product, m.Environment, m.Unit} {
			if !id.MatchString(v) {
				return false
			}
		}
		key := [3]string{m.Account, m.Resource, m.Unit}
		if seen[key] {
			return false
		}
		seen[key] = true
		if r := m.Rate; r != nil && (!id.MatchString(r.Version) || r.Block <= 0 || r.Minor <= 0) {
			return false
		}
	}
	for _, a := range b.Assignments {
		if _, ok := b.Meters[a.Meter]; !ok || a.From.Before(start) || a.Until.After(start.AddDate(0, 1, 0)) || !a.Until.After(a.From) {
			return false
		}
	}
	approved := map[string]bool{}
	for _, x := range b.Transfers {
		if !id.MatchString(x.Approval) || approved[x.Approval] || x.From == x.To || b.Centers[x.From].Account == "" || b.Centers[x.To].Account == "" || x.Minor <= 0 {
			return false
		}
		approved[x.Approval] = true
	}
	return true
}

// Incoming facts cover half-open intervals. A boundary must be split by
// the producer using measured quantities, never by elapsed-time guesses.
func (b Book) Check(f Fact, now time.Time) error {
	m, ok := b.Meters[f.Meter]
	if f.From.Nanosecond()%1000 != 0 || f.Until.Nanosecond()%1000 != 0 {
		return Invalid
	}
	if !ok || f.Account != m.Account || f.Resource != m.Resource || !id.MatchString(f.ID) || f.Source != m.Source || f.Unit != m.Unit || f.Quantity < 0 || !f.Until.After(f.From) || f.Until.After(now) ||
		f.From.UTC().Format("2006-01") != b.Period || f.Until.Add(-time.Nanosecond).UTC().Format("2006-01") != b.Period {
		return Invalid
	}
	if m.Rate != nil {
		if _, err := m.Rate.amount(f.Quantity); err != nil {
			return err
		}
	}
	return nil
}

func (r Rate) amount(n int64) (int64, error) {
	if r.Minor <= 0 {
		return 0, Invalid
	}
	return scaled(n, r.Minor, r.Block)
}

func sameFact(a, b Fact) bool {
	if a.Basis == nil && b.Basis == nil {
		return a == b
	}
	x, xe := json.Marshal(a)
	y, ye := json.Marshal(b)
	return xe == nil && ye == nil && string(x) == string(y)
}

type Entry struct {
	TokenNano   *int64           `json:"tokenNano,omitempty"`
	RuntimeNano *int64           `json:"runtimeNano,omitempty"`
	Fact        Fact             `json:"fact"`
	Resource    Meter            `json:"resource"`
	Minor       *int64           `json:"minor,omitempty"`
	Shares      map[string]int64 `json:"shares,omitempty"`
	Gap         string           `json:"gap,omitempty"`
}
type Summary struct {
	PendingCalls int64 `json:"pendingCalls,omitempty"`
	TokenNano    int64 `json:"tokenNano,omitempty"`
	RuntimeNano  int64 `json:"runtimeNano"`
	Direct       int64 `json:"direct"`
	Shared       int64 `json:"shared"`
	Incoming     int64 `json:"incoming"`
	Outgoing     int64 `json:"outgoing"`
	Net          int64 `json:"net"`
	Budget       int64 `json:"budget"`
	Variance     int64 `json:"variance"`
}
type Report struct {
	TransfersPending bool                `json:"transfersPending"`
	Period           string              `json:"period"`
	Version          string              `json:"version"`
	Currency         string              `json:"currency"`
	Entries          []Entry             `json:"entries"`
	Centers          map[string]*Summary `json:"centers"`
	Missing          []string            `json:"missing"`
	Transfers        []Transfer          `json:"transfers"`
	Priced           int64               `json:"priced"`
	Unallocated      int64               `json:"unallocated"`
	Incomplete       bool                `json:"incomplete"`
}

func (b Book) Compute(facts []Fact, now time.Time) (Report, error) {
	if !b.Valid() {
		return Report{}, Invalid
	}
	report := Report{Period: b.Period, Version: b.Version, Currency: b.Currency, Centers: map[string]*Summary{}, Transfers: b.Transfers}
	for k, c := range b.Centers {
		report.Centers[k] = &Summary{Budget: c.BudgetMinor}
	}
	facts = slices.Clone(facts)
	slices.SortFunc(facts, func(a, c Fact) int {
		if a.Meter < c.Meter {
			return -1
		}
		if a.Meter > c.Meter {
			return 1
		}
		if n := a.From.Compare(c.From); n != 0 {
			return n
		}
		if a.ID < c.ID {
			return -1
		}
		if a.ID > c.ID {
			return 1
		}
		return 0
	})
	seen := map[[2]string]Fact{}
	last := map[string]time.Time{}
	for _, f := range facts {
		if err := b.Check(f, now); err != nil {
			return Report{}, err
		}
		f.From, f.Until = f.From.UTC(), f.Until.UTC()
		k := [2]string{f.Source, f.ID}
		if old, ok := seen[k]; ok {
			if sameFact(old, f) {
				continue
			}
			return Report{}, Conflict
		}
		// Token receipts are independent events. Concurrent inferences
		// can overlap. Counters and time slices still require disjoint windows.
		if f.Source != TokenSource && f.From.Before(last[f.Meter]) {
			return Report{}, Conflict
		}
		seen[k] = f
		last[f.Meter] = f.Until
		e := Entry{Fact: f, Resource: b.Meters[f.Meter]}
		if r := e.Resource.Rate; r == nil {
			e.Gap = "missing_rate"
		} else {
			amount, err := r.amount(f.Quantity)
			if f.Source == RuntimeSource || f.Source == TokenSource {
				if (f.Source == RuntimeSource) != (f.Basis != nil) {
					return Report{}, Incomplete
				}
				// Carry the fraction within its beneficiary's period. Recomputing a
				// deterministic order also accounts for late readings without rounding
				// every short observation to zero on a cent-denominated budget.
				owner := b.allocate(f, 1)
				if len(owner) != 1 {
					return Report{}, Incomplete
				}
				for center := range owner {
					row := report.Centers[center]
					charge, priceErr := r.Nano(f.Quantity)
					if priceErr != nil || row.RuntimeNano > math.MaxInt64-row.TokenNano || charge > math.MaxInt64-row.RuntimeNano-row.TokenNano {
						return Report{}, Overflow
					}
					old, _ := scaled(row.RuntimeNano+row.TokenNano, 1, nanoPerMinor)
					if f.Source == TokenSource {
						row.TokenNano += charge
						e.TokenNano = &charge
					} else {
						row.RuntimeNano += charge
						e.RuntimeNano = &charge
					}
					next, _ := scaled(row.RuntimeNano+row.TokenNano, 1, nanoPerMinor)
					amount = next - old
				}
			}
			if err != nil || amount > math.MaxInt64-report.Priced {
				return Report{}, Overflow
			}
			e.Minor = &amount
			report.Priced += amount
			e.Shares = b.allocate(f, amount)
			if e.Shares == nil {
				e.Gap = "unresolved_assignment"
				report.Unallocated += amount
			}
			for center, n := range e.Shares {
				row := report.Centers[center]
				if len(e.Shares) == 1 {
					row.Direct += n
				} else {
					row.Shared += n
				}
			}
		}
		if e.Gap != "" {
			report.Incomplete = true
		}
		report.Entries = append(report.Entries, e)
	}
	for key := range b.Meters {
		if last[key].IsZero() {
			report.Missing = append(report.Missing, key)
			report.Incomplete = true
		}
	}
	slices.Sort(report.Missing)
	for _, x := range b.Transfers {
		from, to := report.Centers[x.From], report.Centers[x.To]
		if x.Minor > math.MaxInt64-to.Incoming || x.Minor > math.MaxInt64-from.Outgoing {
			return Report{}, Overflow
		}
		from.Outgoing += x.Minor
		to.Incoming += x.Minor
	}
	for _, row := range report.Centers {
		base := row.Direct + row.Shared
		if row.Incoming > math.MaxInt64-base {
			return Report{}, Overflow
		}
		row.Net = base + row.Incoming - row.Outgoing
		if row.Net < 0 {
			// Late measurements cannot turn an internal transfer into a
			// negative bill. Defer both legs until the batch balances.
			report.TransfersPending = true
			report.Incomplete = true
		}
	}
	for _, row := range report.Centers {
		if report.TransfersPending {
			row.Incoming, row.Outgoing = 0, 0
			row.Net = row.Direct + row.Shared
		}
		row.Variance = row.Net - row.Budget
	}
	return report, nil
}

// Reject ambiguity even if one rule would cover the entire interval.
func (b Book) allocate(f Fact, amount int64) map[string]int64 {
	var weights map[string]int64
	for _, a := range b.Assignments {
		if a.Meter != f.Meter || !a.From.Before(f.Until) || !a.Until.After(f.From) {
			continue
		}
		if weights != nil || a.From.After(f.From) || a.Until.Before(f.Until) || len(a.Weights) == 0 {
			return nil
		}
		weights = a.Weights
	}
	if len(weights) == 0 {
		return nil
	}
	for k := range weights {
		if b.Centers[k].Account == "" {
			return nil
		}
	}
	return split(amount, weights)
}

func split(amount int64, weights map[string]int64) map[string]int64 {
	if amount < 0 || len(weights) == 0 {
		return nil
	}
	total := int64(0)
	for _, w := range weights {
		if w <= 0 || w > math.MaxInt64-total {
			return nil
		}
		total += w
	}
	parts := map[string]int64{}
	remainders := map[string]int64{}
	var order []string
	left := amount
	for k, w := range weights {
		q := new(big.Int).Mul(big.NewInt(amount), big.NewInt(w))
		mod := new(big.Int)
		q.QuoRem(q, big.NewInt(total), mod)
		parts[k] = q.Int64()
		remainders[k] = mod.Int64()
		left -= parts[k]
		order = append(order, k)
	}
	slices.Sort(order)
	slices.SortStableFunc(order, func(a, c string) int {
		if remainders[a] > remainders[c] {
			return -1
		}
		if remainders[a] < remainders[c] {
			return 1
		}
		return 0
	})
	for _, k := range order[:left] {
		parts[k]++
	}
	return parts
}
