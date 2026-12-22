// Package usecase coordinates the isolated trial. An IAM identity must have
// an explicit, expiring grant. Funding and resource ownership grant no access.
package usecase

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

var (
	Denied  = errors.New("forbidden")
	Missing = errors.New("not_found")
)

type Grant struct {
	DeliveryStatements []string  `json:"deliveryStatements,omitempty"`
	DeliveryMeters     []string  `json:"deliveryMeters,omitempty"`
	Develop            bool      `json:"develop,omitempty"`
	Review             bool      `json:"review,omitempty"`
	Consume            []string  `json:"consume,omitempty"`
	MaintainPools      []string  `json:"maintainPools,omitempty"`
	ReleasePools       []string  `json:"releasePools,omitempty"`
	Advises            string    `json:"advises,omitempty"`
	Account            string    `json:"account"`
	Principal          string    `json:"principal"`
	Until              time.Time `json:"until"`
	Products           []string  `json:"products,omitempty"`
	Center             string    `json:"center,omitempty"`
	Collect            []string  `json:"collect,omitempty"`
	Finance            bool      `json:"finance,omitempty"`
}
type Policy struct {
	Publishing *Publishing `json:"publishing,omitempty"`
	placement  *poolPlacement
	Workbench  *Workbench                          `json:"workbench,omitempty"`
	Tokens     map[string]TokenStudy               `json:"tokens,omitempty"`
	Pricing    map[string]map[string]quote.Pricing `json:"pricing,omitempty"`
	Studies    map[string]Study                    `json:"studies,omitempty"`
	Offers     []quote.Offer                       `json:"offers"`
	Book       cost.Book                           `json:"book"`
	Grants     []Grant                             `json:"grants"`
}

func (p Policy) Valid() bool {
	if p.Publishing != nil && (!p.Publishing.valid() || !p.validDelivery()) {
		return false
	}
	if p.Workbench != nil && !p.Workbench.valid(p) {
		return false
	}
	if len(p.Offers) == 0 || len(p.Grants) == 0 || !p.Book.Valid() {
		return false
	}
	seen := map[string]bool{}
	for _, o := range p.Offers {
		public, err := p.approved(o)
		if err != nil || !public.Valid() || seen[o.Product] {
			return false
		}
		seen[o.Product] = true
	}
	for id, rules := range p.Pricing {
		if !seen[id] || len(rules) == 0 {
			return false
		}
	}
	bound := map[[2]string]bool{}
	for name, t := range p.Tokens {
		if name != t.Product || !cost.ValidTokenID(name) || !seen[t.Product] || !t.valid(bound) {
			return false
		}
	}
	for key, study := range p.Studies {
		if study.Capacity != nil && (p.Workbench == nil || p.Workbench.ELK == nil || !slices.Contains(p.Workbench.ELK.pools(), key) || !quote.ValidSolutionID(key) || !study.validSearchCapacity(p.Workbench.ELK)) {
			return false
		}
		if _, token := p.Tokens[study.Scope.Product]; token || key == "" || !seen[study.Scope.Product] || !study.Scope.Valid(p.Book) || !study.valid(bound) {
			return false
		}
	}
	users := map[[2]string]bool{}
	for _, g := range p.Grants {
		for _, binding := range g.DeliveryStatements {
			if p.Publishing == nil || g.Center == "" || p.Publishing.Bindings[binding].Account != g.Account || len(g.DeliveryMeters) > 0 {
				return false
			}
		}
		if len(g.DeliveryMeters) > 0 {
			if p.Publishing == nil || g.Center != "" || g.Finance || g.Develop || g.Review || g.Advises != "" || len(g.Products)+len(g.Consume)+len(g.Collect) > 0 {
				return false
			}
			for _, release := range g.DeliveryMeters {
				if p.Publishing.Delivery[release].Center == "" || p.Publishing.Builds[release].Provider != g.Account {
					return false
				}
			}
		}
		if (g.Develop || g.Review || len(g.Consume) > 0) && p.Publishing == nil {
			return false
		}
		for _, id := range g.Consume {
			if p.Publishing.Bindings[id].Account != g.Account {
				return false
			}
		}
		k := [2]string{g.Account, g.Principal}
		if g.Account == "" || g.Principal == "" || g.Until.IsZero() || users[k] {
			return false
		}
		users[k] = true
		if g.Advises != "" && (p.Workbench == nil || g.Account == g.Advises || g.Center != "" || g.Finance || len(g.Collect) > 0 || !slices.Contains(g.Products, "tenancy") || !slices.Contains(g.Products, "business-audit")) {
			return false
		}
		if (g.Finance || g.Center != "") && len(g.Collect) > 0 {
			return false
		}
		if g.Center != "" && p.Book.Centers[g.Center].Account != g.Account {
			return false
		}
		for _, id := range g.MaintainPools {
			if p.Workbench == nil || p.Workbench.ELK == nil || !slices.Contains(p.Workbench.ELK.Elastic, id) {
				return false
			}
		}
		for _, pool := range slices.Concat(g.ReleasePools, g.MaintainPools) {
			d := p.Studies[pool]
			if d.Capacity == nil || g.Center != d.Scope.Center || g.Finance || g.Advises != "" || len(g.Products) > 0 {
				return false
			}
		}
		for _, pr := range g.Products {
			if !seen[pr] {
				return false
			}
		}
		for _, name := range g.Collect {
			if p.Book.Meters[name].Source == "" {
				return false
			}
		}
	}
	return true
}
func (p Policy) Authorize(account, user string, now time.Time) (Grant, error) {
	for _, g := range p.Grants {
		if g.Account == account && g.Principal == user && now.Before(g.Until) {
			return g, nil
		}
	}
	return Grant{}, Denied
}

type Record struct {
	Trial     quote.Trial `json:"trial"`
	Confirmed *time.Time  `json:"confirmed,omitempty"`
}
type Storage interface {
	LockDelivery(context.Context, DeliveryQuote, string, int64) (DeliveryRecord, error)
	Delivery(context.Context, string, string) (DeliveryRecord, error)
	SettleDelivery(context.Context, DeliveryQuote, DeliveryReceipt, DeliveryBill, string) error
	Registry(context.Context) (publication.Registry, error)
	RecordRelease(context.Context, publication.Registry, publication.Change, string, string) error
	PoolState(context.Context, string, int64) (PoolSnapshot, error)
	ChangePool(context.Context, PoolSnapshot, string) error
	ChangePair(context.Context, PoolSnapshot, PoolSnapshot, string) error
	AppendPool(context.Context, string, int64, cost.Book, []cost.Fact, string) error
	PublishSolution(context.Context, Solution) (Solution, error)
	Solution(context.Context, string, string) (Solution, error)
	AcceptSolution(context.Context, Solution, string) (time.Time, error)
	Reserve(context.Context, TokenTrial, int64) error
	Settle(context.Context, TokenTrial, []cost.Fact) error
	TokenCalls(context.Context, string, string) ([]TokenTrial, error)
	Issue(context.Context, quote.Trial) (Record, error)
	Lookup(context.Context, string, string) (Record, error)
	Confirm(context.Context, quote.Trial, string) (time.Time, error)
	Append(context.Context, cost.Book, []cost.Fact, string) error
	History(context.Context, string) (cost.Book, error)
	Facts(context.Context, cost.Book) ([]cost.Fact, map[string]int64, error)
}
type Service struct {
	Policy Policy
	DB     Storage
	Now    func() time.Time
}

func (s Service) Catalog(g Grant) []quote.Offer {
	var list []quote.Offer
	now := s.Now()
	for _, o := range s.Policy.Offers {
		if slices.Contains(g.Products, o.Product) && !now.Before(o.From) && now.Before(o.Until) {
			if public, err := s.Policy.approved(o); err == nil {
				list = append(list, public)
			}
		}
	}
	return list
}
func (s Service) offer(g Grant, product string) (quote.Offer, error) {
	if !slices.Contains(g.Products, product) {
		return quote.Offer{}, Denied
	}
	return s.Policy.product(product)
}
func (p Policy) product(product string) (quote.Offer, error) {
	for _, o := range p.Offers {
		if o.Product == product {
			return p.approved(o)
		}
	}
	return quote.Offer{}, Missing
}
func (p Policy) approved(o quote.Offer) (quote.Offer, error) {
	rules := p.Pricing[o.Product]
	var err error
	if o.Product == "business-audit" && p.Workbench != nil && p.Workbench.ELK != nil {
		rules, err = p.searchPrices(o)
	} else if _, ok := p.Tokens[o.Product]; ok {
		rules, err = p.tokenPrices(o)
	}
	if err != nil {
		return quote.Offer{}, err
	}
	return o.WithPricing(rules)
}
func (s Service) Evaluate(g Grant, r quote.Request) ([]quote.Candidate, error) {
	o, err := s.offer(g, r.Product)
	if err != nil {
		return nil, err
	}
	return o.Evaluate(r, s.Now())
}
func (s Service) Issue(ctx context.Context, g Grant, in quote.Selection) (Record, error) {
	o, err := s.offer(g, in.Request.Product)
	if err != nil {
		return Record{}, err
	}
	t, err := o.Issue(in, g.Account, g.Principal, s.Now().UTC())
	if err != nil {
		return Record{}, err
	}
	if s.Policy.managed(t.Basis) && t.Basis.Profile(t.Result.Profile).Placement == "shared" {
		// Capacity is reserved in the atomic solution acceptance only.
		return Record{}, Denied
	}
	return s.DB.Issue(ctx, t)
}
func (s Service) Lookup(ctx context.Context, g Grant, id string) (Record, error) {
	if len(g.Products) == 0 {
		return Record{}, Denied
	}
	r, err := s.DB.Lookup(ctx, g.Account, id)
	if err != nil {
		return Record{}, err
	}
	if !slices.Contains(g.Products, r.Trial.Request.Product) {
		return Record{}, Missing
	}
	return r, nil
}

// A handoff describes the exact commercial selection. Only the product
// operator can provision it with independently authorized resources.
type Handoff struct {
	Product    string         `json:"product"`
	Quote      string         `json:"quote"`
	Confirmed  time.Time      `json:"confirmed"`
	Expires    time.Time      `json:"expires"`
	Parameters map[string]any `json:"parameters"`
}

func (s Service) Confirm(ctx context.Context, g Grant, id, fp string) (Handoff, error) {
	r, err := s.Lookup(ctx, g, id)
	if err != nil {
		return Handoff{}, err
	}
	t := r.Trial
	o, err := s.offer(g, t.Request.Product)
	if err != nil {
		return Handoff{}, err
	}
	if s.Policy.managed(o) && t.Basis.Profile(t.Result.Profile).Placement == "shared" {
		if r.Confirmed == nil {
			return Handoff{}, Denied
		}
		if err := s.deliveryReady(ctx, g.Account, id); err != nil {
			return Handoff{}, err
		}
		o = t.Basis
	}
	if err = t.Verify(o, g.Account, fp, s.Now()); err != nil {
		return Handoff{}, err
	}
	at, err := s.DB.Confirm(ctx, t, g.Principal)
	if err != nil {
		return Handoff{}, err
	}
	params := map[string]any{"revision": fp}
	if tier := o.Profile(t.Result.Profile).Tier; tier != "" {
		params["tier"] = tier
	}
	for k, n := range t.Result.Selection {
		params[k] = n
	}
	return Handoff{t.Request.Product, t.ID, at, t.Expires, params}, nil
}

func (s Service) Measure(ctx context.Context, g Grant, f cost.Fact) error {
	if f.Source == cost.RuntimeSource || f.Source == cost.TokenSource || f.Basis != nil || !slices.Contains(g.Collect, f.Meter) {
		return Denied
	}
	b := s.Policy.Book
	if err := b.Check(f, s.Now()); err != nil {
		return err
	}
	return s.DB.Append(ctx, b, []cost.Fact{f}, g.Principal)
}

func (s Service) Costs(ctx context.Context, g Grant, period string) (any, error) {
	if !g.Finance && g.Center == "" {
		return nil, Denied
	}
	b := s.Policy.Book
	if period != "" && period != b.Period {
		if _, err := time.Parse("2006-01", period); err != nil || period > b.Period {
			return nil, Missing
		}
		prior, err := s.DB.History(ctx, period)
		if err != nil {
			return nil, err
		}
		if !g.Finance && prior.Centers[g.Center].Account != g.Account {
			return nil, Missing
		}
		b = prior
	}
	facts, pending, err := s.DB.Facts(ctx, b)
	if err != nil {
		return nil, err
	}
	r, err := b.Compute(facts, s.Now())
	if err != nil {
		return nil, err
	}
	for key, count := range pending {
		if r.Centers[key] == nil {
			return nil, cost.Incomplete
		}
		r.Incomplete = true
		r.Centers[key].PendingCalls = count
	}
	if g.Finance {
		return r, nil
	}
	return b.Project(r, g.Center), nil
}
