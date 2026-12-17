package usecase

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

type Workbench struct {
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
	Plan      quote.Blueprint `json:"plan"`
	Period    string          `json:"period"`
	Resources []ResourceCost  `json:"resources"`
	CostNano  int64           `json:"costNano"`
	GrossNano int64           `json:"grossNano"`
	Digest    string          `json:"digest"`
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
	Buyer    string        `json:"buyer"`
	Adviser  string        `json:"adviser"`
	Estimate Estimate      `json:"estimate"`
	Sheet    Sheet         `json:"sheet"`
	Trials   []quote.Trial `json:"trials"`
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
	return map[string]any{"alias": w.Alias, "template": w.Template, "offers": offers, "period": s.Policy.Book.Period, "targetBps": w.TargetBPS}, nil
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
	plan, err := w.Template.Recommend(d.Brief, d.Option, tenant, audit, now)
	if err != nil {
		return out, none, err
	}
	out.Plan = plan.Blueprint
	for _, item := range plan.Items {
		study, ok := s.Policy.Studies[item.Product]
		if !ok || study.Buyer != g.Advises || study.Scope.Product != item.Product || study.Scope.Environment != d.Brief.Environment || len(study.Pool) > 0 {
			return out, none, Denied
		}
		volume, storage := item.Selected.Selection["enterprises"], int64(0)
		if item.Product == "business-audit" {
			volume = item.Selected.Selection["eventsPerDay"]
			storage = item.Selected.Estimates["retainedRawLimit"]
			if storage <= 0 {
				return out, none, quote.Outside
			}
		}
		f, err := study.Scope.Forecast(s.Policy.Book, w.Reservations, volume, storage, now)
		if err != nil {
			return out, none, err
		}
		if f.TotalNano > math.MaxInt64-out.CostNano || f.TotalNano == 0 {
			return out, none, cost.Overflow
		}
		out.CostNano += f.TotalNano
		budget := s.Policy.Book.Centers[study.Scope.Center].BudgetMinor
		rule := quote.Pricing{TargetBPS: w.TargetBPS, ForecastMinor: 1 + (f.TotalNano-1)/10000000, BudgetMinor: budget}
		assessment, err := rule.Assess(*item.Selected.TotalMinor, f.TotalNano, 1, 1)
		if err != nil {
			return out, none, err
		}
		out.Resources = append(out.Resources, ResourceCost{item.Product, f, assessment})
	}
	if out.Plan.MonthlyMinor > math.MaxInt64/10000000 {
		return out, none, cost.Overflow
	}
	out.GrossNano = out.Plan.MonthlyMinor*10000000 - out.CostNano
	out.Digest = digest([]any{"matrix.workbench.v1", g.Account, g.Principal, g.Advises, w, out})
	return out, plan, nil
}
func (s Service) Compare(g Grant, c Comparison) ([]Estimate, error) {
	if len(c.Options) < 1 || len(c.Options) > 4 {
		return nil, quote.Invalid
	}
	now := s.Now().UTC()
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
	internal, plan, err := s.estimate(g, Alternative{p.Brief, p.Option}, now)
	if err != nil {
		return Sheet{}, err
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
	internal, plan, err := s.estimate(s.Policy.Grants[index], Alternative{v.Sheet.Plan.Brief, v.Sheet.Plan.Option}, now)
	if err != nil || internal.Digest != v.Estimate.Digest || plan.Fingerprint != v.Sheet.Plan.Fingerprint {
		return time.Time{}, quote.Stale
	}
	for i, t := range v.Trials {
		line := plan.Items[i]
		o, err := s.offer(g, line.Product)
		if err != nil || t.ID != id+"-"+line.Product || t.Verify(o, g.Account, line.Selected.Fingerprint, now) != nil {
			return time.Time{}, quote.Stale
		}
	}
	return s.DB.AcceptSolution(ctx, v, g.Principal)
}
