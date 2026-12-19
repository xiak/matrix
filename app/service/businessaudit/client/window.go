package client

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/intakewire"
)

// Windows never cross a credential, producer or route generation.
type writeWindow struct {
	calls []*writeCall
	timer *time.Timer
}

type writeCall struct {
	ctx    context.Context
	body   []byte
	sent   atomic.Pointer[time.Time]
	result chan writeReply
}

type writeReply struct {
	status int
	body   []byte
	err    error
}

func (c *Client) collect(ctx context.Context, r *route, body []byte) (int, []byte, time.Time, error) {
	p := &writeCall{ctx: ctx, body: body, result: make(chan writeReply, 1)}
	r.mu.Lock()
	if r.waiting == nil {
		q := new(writeWindow)
		r.waiting = q
		q.timer = time.AfterFunc(2*time.Millisecond, func() {
			r.mu.Lock()
			if r.waiting != q {
				r.mu.Unlock()
				return
			}
			r.waiting = nil
			r.mu.Unlock()
			c.flush(r, q.calls)
		})
	}
	q := r.waiting
	q.calls = append(q.calls, p)
	if len(q.calls) == intakewire.Limit {
		r.waiting = nil
		q.timer.Stop()
		go c.flush(r, q.calls)
	}
	r.mu.Unlock()

	var result writeReply
	select {
	case result = <-p.result:
	case <-ctx.Done():
		result.err = ctx.Err()
	}
	var sent time.Time
	if at := p.sent.Load(); at != nil {
		sent = *at
	}
	return result.status, result.body, sent, result.err
}

func (c *Client) flush(r *route, calls []*writeCall) {
	live := calls[:0]
	for _, p := range calls {
		if p.ctx.Err() == nil {
			live = append(live, p)
		}
	}
	if len(live) == 0 {
		return
	}
	fail := func(reply writeReply) {
		for _, p := range live {
			p.result <- reply
		}
	}
	// A route can change while calls wait for their neighbours. The
	// drain includes a sent window even if all its callers cancel early.
	r.writing.Add(1)
	defer r.writing.Add(-1)
	if r.live.Err() != nil || c.current.Load() != r || !r.windows.Load() {
		fail(writeReply{err: Unavailable})
		return
	}
	target := c.sites[r.index] + "/v1/events"
	if len(live) == 1 {
		p := live[0]
		now := time.Now()
		p.sent.Store(&now)
		status, data, err := c.attempt(p.ctx, r, http.MethodPost, target, p.body, "application/json", 8192)
		p.result <- writeReply{status, data, err}
		return
	}
	var input intakewire.Window
	for _, p := range live {
		input.Events = append(input.Events, p.body)
	}
	body, err := json.Marshal(input)
	if err != nil {
		fail(writeReply{err: err})
		return
	}
	sent := time.Now()
	for _, p := range live {
		p.sent.Store(&sent)
	}
	status, raw, err := c.attempt(r.live, r, http.MethodPost, target, body, intakewire.MediaType, intakewire.MaxReply)
	if err != nil {
		fail(writeReply{err: err})
		return
	}
	if status != http.StatusOK {
		// A rolling downgrade can leave a previous advertisement alive.
		// Only representation rejection can fall back to individual calls.
		if status == 400 || status == 415 {
			r.windows.Store(false)
			fail(writeReply{err: Unavailable})
		} else if len(raw) <= 8192 {
			fail(writeReply{status: status, body: raw})
		} else {
			fail(writeReply{err: Unavailable})
		}
		return
	}
	var reply intakewire.Reply
	if contractjson.DecodeObjectBytes(raw, intakewire.MaxReply, &reply) != nil || len(reply.Results) != len(live) {
		fail(writeReply{err: Unavailable})
		return
	}
	// Validate the entire association before releasing any response.
	for i, v := range reply.Results {
		if v.Input != intakewire.Input(live[i].body) || len(v.Body) == 0 || len(v.Body) > 8192 {
			fail(writeReply{err: Unavailable})
			return
		}
		switch v.Status {
		case http.StatusOK:
			var event domain.Event
			var receipt domain.Receipt
			if json.Unmarshal(live[i].body, &event) != nil || contractjson.DecodeObjectBytes(v.Body, 8192, &receipt) != nil || !receipt.Matches(event) {
				fail(writeReply{err: Unavailable})
				return
			}
		case 400, 403, 409, 429, 503:
		default:
			fail(writeReply{err: Unavailable})
			return
		}
	}
	for i, v := range reply.Results {
		live[i].result <- writeReply{status: v.Status, body: v.Body}
	}
}
