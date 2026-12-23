package usecase

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
)

// Deployment attestation and service credentials are offline operator inputs.
// Neither a developer nor a reviewer can grant a new artifact through the API.
type Publishing struct {
	Delivery              map[string]DeliveryPolicy `json:"delivery,omitempty"`
	publication.Inventory `json:"inventory"`
	Runtimes              map[string]string `json:"runtimes"`
}

func (p Publishing) valid() bool {
	if !p.Valid() || len(p.Runtimes) != len(p.Builds) {
		return false
	}
	used := map[string]bool{}
	for k := range p.Builds {
		h := p.Runtimes[k]
		b, e := hex.DecodeString(h)
		if e != nil || len(b) != 32 || used[h] || hex.EncodeToString(b) != h {
			return false
		}
		used[h] = true
	}
	return true
}

type Studio struct {
	Pools       []PoolOccupancy      `json:"pools,omitempty"`
	Statements  []string             `json:"statements,omitempty"`
	CostCenter  string               `json:"costCenter,omitempty"`
	Bundles     []BundleOption       `json:"bundles,omitempty"`
	Revision    int64                `json:"revision"`
	Author      bool                 `json:"author"`
	Reviewer    bool                 `json:"reviewer"`
	Builds      map[string]Candidate `json:"builds"`
	Connections []Connection         `json:"connections"`
}
type Candidate struct {
	publication.Release
	Fingerprint string `json:"fingerprint"`
	CanReview   bool   `json:"canReview"`
}
type Connection struct {
	publication.Subscription
	Options map[string]publication.Contract `json:"options"`
}

func (s Service) Studio(ctx context.Context, g Grant) (Studio, error) {
	out := Studio{Author: g.Develop, Reviewer: g.Review, Builds: map[string]Candidate{}}
	p := s.Policy.Publishing
	if p == nil {
		return out, Denied
	}
	for release, d := range p.Delivery {
		if g.Center != "" && g.Center == d.Center && p.Builds[release].Provider == g.Account {
			out.CostCenter = g.Center
			break
		}
	}
	out.Statements = g.DeliveryStatements
	if !g.Develop && !g.Review && len(g.Consume) == 0 && out.CostCenter == "" && len(out.Statements) == 0 {
		return out, Denied
	}
	r, err := s.DB.Registry(ctx)
	if err != nil {
		return out, err
	}
	out.Revision = r.Revision
	if out.CostCenter != "" {
		out.Bundles = p.bundleOptions(r, g, s.Now())
		for key, d := range p.Delivery {
			if d.Pool == nil || g.Center != d.Center || p.Builds[key].Provider != g.Account {
				continue
			}
			b, e := d.Pool.booking(key, r)
			if e != nil {
				return Studio{}, e
			}
			out.Pools = append(out.Pools, b.Occupancy)
		}
	}
	if g.Develop || g.Review {
		for k, m := range p.Builds {
			if m.Provider != g.Account {
				continue
			}
			v, ok := r.Releases[k]
			if !ok {
				v = publication.Release{Manifest: m, State: "verified"}
			}
			out.Builds[k] = Candidate{v, v.Fingerprint(), v.State == "review" && v.Author != g.Principal && g.Review}
		}
	}
	for _, key := range g.Consume {
		b := p.Bindings[key]
		if b.Account != g.Account {
			return Studio{}, Denied
		}
		sub, exists := r.Subscriptions[key]
		if !exists {
			sub = publication.Subscription{Binding: b, State: "new"}
		} else if sub.Binding != b {
			return Studio{}, Denied
		}
		c := Connection{sub, map[string]publication.Contract{}}
		for k, v := range r.Releases {
			if b.Provider == v.Provider && b.Product == v.Product && b.Environment == v.Environment && (sub.Release == k || sub.Previous == k || r.Available(p.Inventory, k, s.Now())) {
				contract := p.publicLimit(k, key, v.Public())
				if contract.PerMinute > 0 {
					c.Options[k] = contract
				}
			}
		}
		out.Connections = append(out.Connections, c)
	}
	return out, nil
}
func (s Service) ChangePublication(ctx context.Context, g Grant, c publication.Change) error {
	if s.Policy.Publishing == nil {
		return Denied
	}
	r, err := s.DB.Registry(ctx)
	if err != nil {
		return err
	}
	pool := s.Policy.Publishing.Delivery[c.Key].Pool
	a := publication.Actor{DrainBeforeCancel: pool != nil && pool.Dispatch != nil, Account: g.Account, Principal: g.Principal, Author: g.Develop, Reviewer: g.Review, Consume: g.Consume}
	if err = r.Apply(s.Policy.Publishing.Inventory, a, c, s.Now()); err != nil {
		return err
	}
	if err = s.Policy.Publishing.CheckReservations(r); err != nil {
		return err
	}
	return s.DB.RecordRelease(ctx, r, c, g.Account, g.Principal)
}

type AccessRequest struct {
	Dispatch bool   `json:"dispatch,omitempty"`
	Elastic  bool   `json:"elastic,omitempty"`
	Key      string `json:"key"`
	Binding  string `json:"binding"`
	Tenant   string `json:"tenant"`
	Consumer string `json:"consumer"`
}

func (p *Publishing) runtimeCredential(key, release string) bool {
	h := sha256.Sum256([]byte(key))
	return p != nil && len(key) >= 32 && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h[:])), []byte(p.Runtimes[release])) == 1
}

func (s Service) ProductAccess(ctx context.Context, key string, q AccessRequest) (publication.Contract, error) {
	p := s.Policy.Publishing
	if !p.runtimeCredential(key, q.Key) {
		return publication.Contract{}, Denied
	}
	r, err := s.DB.Registry(ctx)
	if err != nil {
		return publication.Contract{}, err
	}
	b := p.Bindings[q.Binding]
	if b.Tenant != q.Tenant || b.Consumer != q.Consumer {
		return publication.Contract{}, Denied
	}
	pool := p.Delivery[q.Key].Pool
	if q.Elastic != (pool != nil && pool.Dispatch != nil) {
		return publication.Contract{}, Denied
	}
	access := r.Access
	if q.Dispatch && q.Elastic {
		access = r.DispatchAccess
	}
	now := s.Now()
	contract, err := access(p.Inventory, q.Key, q.Binding, now)
	if err == publication.Denied && !q.Dispatch && r.Replaced(p.Inventory, q.Key, q.Binding, now) {
		return publication.Contract{}, publication.Upgraded
	}
	if err != nil {
		return publication.Contract{}, err
	}
	contract = p.publicLimit(q.Key, q.Binding, contract)
	if contract.PerMinute < 1 {
		return publication.Contract{}, Denied
	}
	return contract, nil
}
