package usecase

import (
	"context"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
)

// Reconstruct recent arrivals from committed reservations, under a version
// vector. Resuming a controller or losing a warm slot cannot replay a burst.
func (p Policy) preheat(ctx context.Context, db PoolStore, standby PoolSnapshot, now time.Time) error {
	w := p.Workbench.ELK
	versions := map[string]int64{}
	var slots []cost.Slot
	var previous, last time.Time
	var demand PoolMember
	var first string
	var signals []string
	for _, key := range w.pools() {
		v, err := db.PoolState(ctx, key, 0)
		if err != nil {
			return err
		}
		if v.ID != key || !p.bound(v) {
			return cost.Conflict
		}
		if v.Transfer != nil || v.Phase == cost.Warm || v.Phase == cost.Warming || v.Phase == cost.Starting {
			return nil
		}
		versions[key] = v.Version
		signals = append(signals, v.Signal)
		if v.Phase == cost.Parked {
			if first == "" {
				first = key
			}
			continue
		}
		if !v.ready() && v.Phase != cost.Cooling {
			continue
		}
		load, err := p.Studies[key].load(v.Members)
		if err != nil {
			return err
		}
		slots = append(slots, cost.Slot{Phase: cost.Ready, Load: load})
		for _, m := range v.Members {
			if m.Arrival == nil {
				continue
			}
			at := *m.Arrival
			if at.After(last) {
				previous, last, demand = last, at, m
			} else if at.After(previous) {
				previous = at
			}
		}
	}
	if first != standby.ID || !w.Prediction.Due(now, previous, last) {
		return nil
	}
	signal := digest([]any{demand.ID, last})
	if slices.Contains(signals, signal) {
		return nil
	}
	d := p.Studies[standby.ID]
	if _, _, err := d.Capacity.Place(slots, demand.Units, d.Dimension); err != cost.Exhausted {
		return err
	}
	if _, err := d.Capacity.Reserve(cost.ReservationLoad{}, demand.Units); err != nil {
		return err
	}
	standby.Expected, standby.Signal, standby.Phase = versions, signal, cost.Warming
	standby.Version++
	return db.ChangePool(ctx, standby, "pool-forecast")
}

// A single, provider-pinned route can drain the last tenant of a spare.
// No transfer can change the purchase, issuer, evidence custodian or price.
type Transfer struct {
	Route       string `json:"route,omitempty"`
	Basis       string `json:"basis,omitempty"`
	From        string `json:"from"`
	To          string `json:"to"`
	Reservation string `json:"reservation"`
	Revision    string `json:"revision"`
	Epoch       int64  `json:"epoch"`
}

type TransferStore interface {
	PoolState(context.Context, string, int64) (PoolSnapshot, error)
	Lookup(context.Context, string, string) (Record, error)
	ChangePair(context.Context, PoolSnapshot, PoolSnapshot, string) error
}

// A communication failure is not a rollback. Keep both pools online and
// fenced until replay of this epoch returns a durable product decision.
func (p Policy) Consolidate(ctx context.Context, db TransferStore, from, to, reservation string, now time.Time, project func(context.Context, Transfer) (bool, error), terms *MigrationTerms) error {
	if p.Workbench == nil || p.Workbench.ELK == nil || project == nil {
		return Denied
	}
	w := p.Workbench.ELK
	if w.Prediction == nil || w.Prediction.MergeBPS == 0 || to != w.AuditTariff || !slices.Contains(w.Elastic, from) || len(reservation) != 64 {
		return Denied
	}
	a, err := db.PoolState(ctx, from, 0)
	if err != nil {
		return err
	}
	if a.Phase != cost.Ready || a.Hosting || len(a.Members) != 1 || a.Members[0].ID != reservation || a.Members[0].Home != "" {
		return nil
	}
	b, err := db.PoolState(ctx, to, 0)
	if err != nil {
		return err
	}
	if a.ID != from || b.ID != to || !p.bound(a) || !p.bound(b) {
		return cost.Conflict
	}
	m := a.Members[0]
	var route, basis string
	if terms != nil {
		bill, e := terms.Account(nil)
		if e != nil || terms.Tariff.Protection || terms.TargetBPS != p.Workbench.TargetBPS || terms.Currency != p.Book.Currency || bill.BelowTarget || bill.OverBudget {
			return Denied
		}
		route, basis = terms.Route, bill.Basis
	}
	if a.Transfer == nil {
		grace := time.Duration(w.IdleSeconds) * time.Second
		if b.Transfer != nil || now.Sub(b.Changed) < grace || now.Sub(a.Changed) < grace || b.contains(m.Buyer, m.Quote) {
			return nil
		}
		d := p.Studies[to]
		load, e := d.load(b.Members)
		if e != nil {
			return e
		}
		if !w.Prediction.CanFold(*d.Capacity, load, m.Units, d.Dimension) {
			return nil
		}
		r, e := db.Lookup(ctx, m.Buyer, m.Quote)
		if e != nil {
			return e
		}
		if r.Confirmed == nil || r.Trial.Result.Profile != m.Profile || len(r.Trial.Result.Fingerprint) != 64 {
			return cost.Conflict
		}
		a.Version++
		b.Version++
		a.Transfer = &Transfer{Route: route, Basis: basis, From: from, To: to, Reservation: m.ID, Revision: r.Trial.Result.Fingerprint, Epoch: a.Version}
		b.Transfer = a.Transfer
		return db.ChangePair(ctx, a, b, "pool-reserve")
	}
	move := *a.Transfer
	if b.Transfer == nil || *b.Transfer != move || move.From != from || move.To != to || move.Epoch != a.Version || move.Reservation != reservation || move.Route != route || move.Basis != basis {
		return cost.Conflict
	}
	committed, err := project(ctx, move)
	if err != nil {
		return err
	}
	a.Transfer, b.Transfer = nil, nil
	a.Version++
	b.Version++
	actor := "pool-rollback"
	a.LastMove = "aborted"
	if committed {
		actor = "pool-commit"
		a.LastMove = "committed"
		m.Home = from
		m.Arrival = nil
		b.Members = append(slices.Clone(b.Members), m)
		a.Members = nil
		a.Hosting = true
		a.Phase = cost.Cooling
		a.Sample, b.Sample = nil, nil
	}
	return db.ChangePair(ctx, a, b, actor)
}
