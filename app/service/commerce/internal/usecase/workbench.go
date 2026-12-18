package usecase

import (
	"context"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

type Workbench struct {
	ELK          *SearchCapacity             `json:"elk,omitempty"`
	Alias        string                      `json:"alias"`
	Template     quote.Template              `json:"template"`
	Reservations map[string]cost.Reservation `json:"reservations"`
	TargetBPS    int64                       `json:"targetBps"`
}
type Alternative struct {
	Brief  quote.Brief  `json:"brief"`
	Option quote.Option `json:"option"`
}
type Comparison struct {
	Brief   quote.Brief    `json:"brief"`
	Options []quote.Option `json:"options"`
}
type ResourceCost struct {
	Product    string           `json:"product"`
	Forecast   cost.Forecast    `json:"forecast"`
	Assessment quote.Assessment `json:"assessment"`
}
type Estimate struct {
	Pool          *PoolEstimate   `json:"pool,omitempty"`
	BudgetBlocked bool            `json:"budgetBlocked,omitempty"`
	Plan          quote.Blueprint `json:"plan"`
	Period        string          `json:"period"`
	Resources     []ResourceCost  `json:"resources"`
	CostNano      int64           `json:"costNano"`
	GrossNano     int64           `json:"grossNano"`
	Digest        string          `json:"digest"`
}
type Proposal struct {
	Brief  quote.Brief  `json:"brief"`
	Option quote.Option `json:"option"`
	ID     string       `json:"id"`
	Digest string       `json:"digest"`
}
type Sheet struct {
	ID          string          `json:"id"`
	Plan        quote.Blueprint `json:"plan"`
	Issued      time.Time       `json:"issued"`
	Expires     time.Time       `json:"expires"`
	Fingerprint string          `json:"fingerprint"`
}
type Solution struct {
	Admission *PoolSnapshot `json:"-"`
	Confirmed *time.Time    `json:"-"`
	Buyer     string        `json:"buyer"`
	Adviser   string        `json:"adviser"`
	Estimate  Estimate      `json:"estimate"`
	Sheet     Sheet         `json:"sheet"`
	Trials    []quote.Trial `json:"trials"`
}

func (s Service) Workspace(g Grant) (any, error) {
	w := s.Policy.Workbench
	if w == nil || g.Advises == "" {
		return nil, Denied
	}
	offers := s.Catalog(g)
	for _, product := range []string{"tenancy", "business-audit"} {
		if !slices.ContainsFunc(offers, func(o quote.Offer) bool { return o.Product == product }) {
			return nil, quote.Unavailable
		}
	}
	out := map[string]any{"alias": w.Alias, "template": w.Template, "offers": offers, "period": s.Policy.Book.Period, "targetBps": w.TargetBPS}
	if w.ELK != nil && s.Policy.Studies[w.ELK.AuditTariff].Capacity != nil {
		out["managedPool"] = true
	}
	return out, nil
}
func (s Service) estimate(g Grant, d Alternative, now time.Time) (Estimate, quote.Recommendation, error) {
	out := Estimate{Period: s.Policy.Book.Period}
	none := quote.Recommendation{}
	w := s.Policy.Workbench
	if w == nil || g.Advises == "" || g.Account == g.Advises {
		return out, none, Denied
	}
	tenant, err := s.offer(g, "tenancy")
	if err != nil {
		return out, none, err
	}
	audit, err := s.offer(g, "business-audit")
	if err != nil {
		return out, none, err
	}
	plans, err := w.Template.Candidates(d.Brief, d.Option, tenant, audit, now)
	if err != nil {
		return out, none, err
	}
	var rejected error = quote.Unavailable
	for _, plan := range plans {
		result := Estimate{Period: out.Period, Plan: plan.Blueprint}
		if s.Policy.placement != nil {
			_, _, result.Pool, err = s.Policy.candidate(audit, audit.Profile(plan.Items[1].Selected.Profile), now)
			if err == quote.Outside || err == cost.Exhausted {
				rejected = err
				continue
			}
			if err != nil {
				return out, none, err
			}
		}
		valid := true
		for _, item := range plan.Items {
			line, err := s.Policy.projectedLine(g.Advises, item, audit, now)
			if err != nil {
				return out, none, err
			}
			if w.ELK != nil && line.Assessment.BelowTarget {
				valid = false
				break
			}
			if line.Forecast.TotalNano > math.MaxInt64-result.CostNano {
				return out, none, cost.Overflow
			}
			result.CostNano += line.Forecast.TotalNano
			result.Resources = append(result.Resources, line)
		}
		if !valid {
			continue
		}
		if plan.MonthlyMinor > math.MaxInt64/10000000 {
			return out, none, cost.Overflow
		}
		result.GrossNano = plan.MonthlyMinor*10000000 - result.CostNano
		result.BudgetBlocked = w.ELK != nil && plan.BudgetDeltaMinor > 0
		result.Digest = digest([]any{"matrix.workbench.v1", g.Account, g.Principal, g.Advises, w, result})
		return result, plan, nil
	}
	return out, none, rejected
}
func (s Service) Compare(ctx context.Context, g Grant, c Comparison) ([]Estimate, error) {
	if len(c.Options) < 1 || len(c.Options) > 4 {
		return nil, quote.Invalid
	}
	if g.Advises == "" {
		return nil, Denied
	}
	now := s.Now().UTC()
	s, err := s.forPlacement(ctx, g.Advises, c.Brief.Renew, now)
	if err != nil {
		return nil, err
	}
	var out []Estimate
	for _, choice := range c.Options {
		result, _, err := s.estimate(g, Alternative{c.Brief, choice}, now)
		if err != nil {
			return nil, err
		}
		out = append(out, result)
	}
	return out, nil
}

// Only the signed-in adviser's delegated buyer can receive this quote.
// A quote never implies provisioning or authority to accept it.
func (s Service) Publish(ctx context.Context, g Grant, p Proposal) (Sheet, error) {
	now := s.Now().UTC()
	if !quote.ValidSolutionID(p.ID) {
		return Sheet{}, quote.Invalid
	}
	if g.Advises == "" {
		return Sheet{}, Denied
	}
	s, err := s.forPlacement(ctx, g.Advises, p.Brief.Renew, now)
	if err != nil {
		return Sheet{}, err
	}
	if p.Brief.Renew == p.ID {
		return Sheet{}, quote.Invalid
	}
	internal, plan, err := s.estimate(g, Alternative{p.Brief, p.Option}, now)
	if err != nil {
		return Sheet{}, err
	}
	if internal.BudgetBlocked {
		return Sheet{}, quote.Budget
	}
	if p.Digest != internal.Digest {
		return Sheet{}, quote.Stale
	}
	value := Solution{Buyer: g.Advises, Adviser: g.Account + "/" + g.Principal, Estimate: internal, Sheet: Sheet{ID: p.ID, Plan: plan.Blueprint, Issued: now, Expires: g.Until.UTC()}}
	for i, item := range plan.Items {
		offer, err := s.offer(g, item.Product)
		if err != nil {
			return Sheet{}, err
		}
		trial, err := offer.Issue(quote.Selection{ID: p.ID + "-" + item.Product, Request: plan.Requests[i], Fingerprint: item.Selected.Fingerprint}, g.Advises, g.Principal, now)
		if err != nil {
			return Sheet{}, err
		}
		if trial.Expires.Before(value.Sheet.Expires) {
			value.Sheet.Expires = trial.Expires
		}
		value.Trials = append(value.Trials, trial)
	}
	value.Sheet.Fingerprint = digest([]any{"matrix.workbench.offer.v1", g.Advises, value.Sheet})
	stored, err := s.DB.PublishSolution(ctx, value)
	if err != nil {
		return Sheet{}, err
	}
	if !now.Before(stored.Sheet.Expires) {
		return Sheet{}, quote.Stale
	}
	return stored.Sheet, nil
}
func (s Service) customer(ctx context.Context, g Grant, id string) (Solution, error) {
	if s.Policy.Workbench == nil || g.Advises != "" || !slices.Contains(g.Products, "tenancy") || !slices.Contains(g.Products, "business-audit") || !quote.ValidSolutionID(id) {
		return Solution{}, Denied
	}
	v, err := s.DB.Solution(ctx, g.Account, id)
	if err != nil {
		return Solution{}, err
	}
	if v.Buyer != g.Account || v.Sheet.ID != id || len(v.Trials) != 2 {
		return Solution{}, Missing
	}
	return v, nil
}
func (s Service) Export(ctx context.Context, g Grant, id string) (Sheet, error) {
	v, err := s.customer(ctx, g, id)
	if err != nil {
		return Sheet{}, err
	}
	return v.Sheet, nil
}
func (s Service) Accept(ctx context.Context, g Grant, id, fingerprint string) (time.Time, error) {
	v, err := s.customer(ctx, g, id)
	if err != nil {
		return time.Time{}, err
	}
	now := s.Now().UTC()
	if now.Before(v.Sheet.Issued) || !now.Before(v.Sheet.Expires) || v.Sheet.Fingerprint != fingerprint || v.Estimate.Period != now.Format("2006-01") {
		return time.Time{}, quote.Stale
	}
	// Re-evaluate the original delegation and its private cost basis. A revoked
	// mandate or a new rate version requires a fresh comparison and approval.
	index := slices.IndexFunc(s.Policy.Grants, func(a Grant) bool {
		return a.Advises == g.Account && a.Account+"/"+a.Principal == v.Adviser && a.Principal == v.Trials[0].IssuedBy && now.Before(a.Until)
	})
	if index < 0 {
		return time.Time{}, quote.Stale
	}
	if v.Confirmed != nil && v.Estimate.Pool != nil {
		return *v.Confirmed, nil
	}
	s, err = s.forPlacement(ctx, g.Account, v.Sheet.Plan.Brief.Renew, now)
	if err != nil {
		return time.Time{}, err
	}
	internal, plan, err := s.estimate(s.Policy.Grants[index], Alternative{v.Sheet.Plan.Brief, v.Sheet.Plan.Option}, now)
	if err != nil || internal.BudgetBlocked || internal.Digest != v.Estimate.Digest || plan.Fingerprint != v.Sheet.Plan.Fingerprint {
		return time.Time{}, quote.Stale
	}
	for i, t := range v.Trials {
		line := plan.Items[i]
		o, err := s.offer(g, line.Product)
		if err != nil || t.ID != id+"-"+line.Product || t.Verify(o, g.Account, line.Selected.Fingerprint, now) != nil {
			return time.Time{}, quote.Stale
		}
	}
	v.Admission, err = s.admission(v)
	if err != nil {
		return time.Time{}, err
	}
	return s.DB.AcceptSolution(ctx, v, g.Principal)
}

// SolutionMargin starts from a finance-authorized onboarding study. Neither
// buyer identifiers nor a list of potentially unrelated receipts are input.
func (s Service) SolutionMargin(ctx context.Context, g Grant, id string) (cost.Comparison, error) {
	return s.SolutionMarginAt(ctx, g, id, 0)
}

func (s Service) SolutionMarginAt(ctx context.Context, g Grant, id string, version int64) (cost.Comparison, error) {
	var empty cost.Comparison
	anchor, ok := s.Policy.Studies[id]
	if !g.Finance {
		return empty, Denied
	}
	number, found := strings.CutSuffix(anchor.Quote, "-tenancy")
	if !ok || anchor.Scope.Product != "tenancy" || !found || !quote.ValidSolutionID(number) || anchor.Buyer == "" {
		return empty, Missing
	}
	v, err := s.DB.Solution(ctx, anchor.Buyer, number)
	if err != nil {
		return empty, err
	}
	if v.Confirmed == nil || v.Buyer != anchor.Buyer || v.Sheet.ID != number || len(v.Sheet.Plan.Items) != 2 || len(v.Estimate.Resources) != 2 || v.Estimate.Period != s.Policy.Book.Period || v.Estimate.Plan.Fingerprint != v.Sheet.Plan.Fingerprint {
		return empty, quote.Stale
	}
	var lines []cost.Margin
	target := v.Estimate.Resources[0].Assessment.TargetBPS
	for i, item := range v.Sheet.Plan.Items {
		if item.Product != []string{"tenancy", "business-audit"}[i] || item.Selected.TotalMinor == nil || v.Estimate.Resources[i].Product != item.Product || v.Estimate.Resources[i].Assessment.TargetBPS != target {
			return empty, quote.Stale
		}
		receipt := number + "-" + item.Product
		confirmed, err := s.DB.Lookup(ctx, v.Buyer, receipt)
		if err != nil {
			return empty, err
		}
		if confirmed.Confirmed == nil || !v.Confirmed.Equal(*confirmed.Confirmed) || confirmed.Trial.Result.Fingerprint != item.Selected.Fingerprint {
			return empty, quote.Stale
		}
		study, member := "", ""
		var revision int64
		for key, d := range s.Policy.Studies {
			if d.Scope.Product != item.Product || d.Scope.Environment != v.Sheet.Plan.Brief.Environment {
				continue
			}
			if d.Capacity != nil {
				if item.Placement != "shared" {
					continue
				}
				if version == 0 {
					snap, e := s.DB.PoolState(ctx, key, 0)
					if e != nil {
						return empty, e
					}
					if !snap.contains(v.Buyer, receipt) {
						continue
					}
				} else if !v.Estimate.Pool.matches(s.Policy.Workbench.ELK, key) {
					continue
				}
				d, _, err = s.studyAt(ctx, key, version)
				if err != nil {
					return empty, err
				}
			}
			for _, purchase := range d.purchases() {
				if purchase.Buyer == v.Buyer && purchase.Quote == receipt {
					if study != "" {
						return empty, cost.Conflict
					}
					study, member, revision = key, purchase.ID, d.revision
				}
			}
		}
		if study == "" {
			return empty, cost.Incomplete
		}
		if version != 0 && item.Product == "business-audit" && revision == 0 {
			return empty, Missing
		}
		statement, err := s.MarginAt(ctx, g, study, revision)
		if err != nil {
			return empty, err
		}
		part, ok := statement.Portions[member]
		if !ok || part.Profile != item.Selected.Profile || part.MonthlyMinor != *item.Selected.TotalMinor {
			return empty, quote.Stale
		}
		m := statement.Margin
		m.MonthlyMinor, m.CostNano, m.RevenueNano = part.MonthlyMinor, part.CostNano, part.RevenueNano
		lines = append(lines, m)
	}
	return cost.CompareWindow(lines, v.Sheet.Plan.MonthlyMinor, v.Estimate.CostNano, target)
}
