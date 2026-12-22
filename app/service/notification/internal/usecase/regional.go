package usecase

import (
	"context"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

// A site owns queue work, never admission, customer credentials or the ledger.
// The route is provisioned by the operator. No request can supply an address.
type regionalDelivery struct {
	site    string
	connect func(context.Context) (DispatchConnection, error)
}

type SiteTransfer struct {
	Pool        int    `json:"pool"`
	Revision    int64  `json:"revision"`
	Generation  string `json:"generation"`
	Destination string `json:"destination"`
}
type siteRequest struct {
	SiteTransfer
	ctx    context.Context
	result chan error
}

func (d *Dispatcher) EnableStandby(site string, connect func(context.Context) (DispatchConnection, error)) error {
	if !domain.ValidKey(site) || site == "home" || connect == nil || d.regional != nil {
		return domain.Invalid
	}
	d.regional = &regionalDelivery{site, connect}
	d.moves = make(chan siteRequest)
	return nil
}
func (d *Dispatcher) site(away bool) string {
	if away {
		return d.regional.site
	}
	return "home"
}

// All operator commands and periodic placement decisions use the same loop.
func (d *Dispatcher) Transfer(ctx context.Context, op SiteTransfer) error {
	if d.regional == nil {
		return domain.Denied
	}
	r := siteRequest{op, ctx, make(chan error, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case d.moves <- r:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-r.result:
		return err
	}
}
func failed(p *consumerPool) bool {
	if p.link.IsClosed() {
		return true
	}
	for _, m := range p.live {
		select {
		case <-m.Done():
			return true
		default:
		}
	}
	return false
}
func (d *Dispatcher) reclaim(ctx context.Context, ids []string) error {
	reclaim, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, id := range ids {
		if err := d.Store.RequeueUnclaimed(reclaim, id); err != nil {
			return err
		}
	}
	return nil
}

func (d *Dispatcher) transfer(ctx context.Context, req siteRequest) error {
	p := d.pools[req.Pool]
	snapshot := d.Status()
	if !snapshot.Healthy || p == nil || p.link == nil || p.generation == "" || p.generation != req.Generation ||
		d.plan.Revision != req.Revision || req.Destination != d.site(!p.away) ||
		len(p.live) != len(p.members) || len(p.live) == 0 || failed(p) {
		return domain.Conflict
	}
	ids := slices.Clone(p.members)
	for _, id := range ids {
		a, ok := d.plan.Assignments[id]
		if !ok || a.Draining || p.live[id] == nil {
			return domain.Conflict
		}
	}
	// Invalidate this generation even if preparation fails. A lost response
	// cannot authorize a second change on the same observation.
	p.generation = ""
	dst := &consumerPool{away: !p.away, live: map[string]PreparedMember{}}
	prepared := map[string]PreparedMember{}
	committed := false
	defer func() {
		for _, m := range prepared {
			m.Stop()
		}
		if !committed {
			d.stop(dst)
			d.counters.Rollbacks++
		}
	}()
	for _, id := range ids {
		m, e := d.prepare(ctx, dst, id)
		if e != nil {
			return e
		}
		prepared[id] = m
	}
	fresh, e := d.Source.Plan(req.ctx, "", req.Revision)
	if e != nil || req.ctx.Err() != nil || !sameRoster(d.plan, fresh) {
		return domain.Conflict
	}
	// From the first stop through rollback or commit the process lifetime,
	// not the operator's HTTP request, owns the barrier.
	for _, id := range ids {
		p.release(id)
	}
	restore := func(err error) error {
		for _, id := range ids {
			dst.release(id)
		}
		// Tickets issued during partial activation must also be retired.
		if e := d.reclaim(ctx, ids); e != nil {
			d.stop(p)
			p.recovering = true
			return e
		}
		for _, id := range ids {
			if m, e := d.prepare(ctx, p, id); e == nil {
				_ = p.activate(id, m)
			}
		}
		if len(p.live) == len(ids) {
			d.counters.Restorations++
		}
		return err
	}
	if e := d.reclaim(ctx, ids); e != nil {
		return restore(e)
	}
	fresh, e = d.Source.Plan(ctx, "", req.Revision)
	if e != nil || !sameRoster(d.plan, fresh) {
		return restore(domain.Conflict)
	}
	for _, id := range ids {
		m := prepared[id]
		delete(prepared, id)
		if err := dst.activate(id, m); err != nil {
			return restore(err)
		}
	}
	if failed(dst) {
		return restore(domain.Conflict)
	}
	d.stop(p)
	p.link, p.live, p.away = dst.link, dst.live, dst.away
	committed = true
	d.counters.Transfers++
	return nil
}
