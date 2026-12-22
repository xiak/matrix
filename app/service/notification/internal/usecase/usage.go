package usecase

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sync"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
)

// Usage records handoffs separately from durable completion. If a provider
// accepted an operation but the outbox commit failed, reconciliation is needed.
type Usage struct {
	transit           notification.Transit
	mu                sync.Mutex
	attempts, open    int64
	instance, release string
	totals            map[[2]string]notification.Reading
}

func NewUsage(release string) *Usage {
	return &Usage{instance: rand.Text(), release: release, totals: make(map[[2]string]notification.Reading)}
}
func (u *Usage) change(binding, channel string, update func(*notification.Reading)) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	k := [2]string{binding, channel}
	v := u.totals[k]
	update(&v)
	u.totals[k] = v
}
func (u *Usage) Sent(binding, channel string, n int) {
	u.change(binding, channel, func(r *notification.Reading) { r.SentBytes += int64(n) })
}
func (u *Usage) begin(binding, channel string) func(bool, bool) {
	u.change(binding, channel, func(r *notification.Reading) {
		u.attempts++
		u.open++
		r.Unresolved++
		r.Attempts++
	})
	return func(accepted, committed bool) {
		u.change(binding, channel, func(r *notification.Reading) {
			if accepted && channel != "inbox" {
				r.Accepted++
			}
			if committed {
				u.open--
				r.Unresolved--
				if accepted {
					r.Delivered++
				}
			}
		})
	}
}
func (u *Usage) Read(binding, channel string) notification.Reading {
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.totals[[2]string{binding, channel}]
	r.Release, r.Binding, r.Channel, r.At = u.release, binding, channel, time.Now().UTC()
	// A dedicated cost window cannot own CPU used by another scope. Rotate
	// its opaque generation on any other dispatch without exposing counts.
	if u.open == r.Unresolved {
		r.Instance = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%d", u.instance, u.attempts-r.Attempts))))
	}
	return r
}

// RecordTransit includes handshake, unsuccessful prepares and both directions.
func (u *Usage) RecordTransit(site string, sent, received, returned int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.transit.Site = site
	u.transit.Sent += int64(sent)
	u.transit.Received += int64(received)
	u.transit.Returned += int64(returned)
}

func (u *Usage) ReadPool(channel string) notification.Reading {
	u.mu.Lock()
	defer u.mu.Unlock()
	r := notification.Reading{Release: u.release, Channel: channel, At: time.Now().UTC(), Unresolved: u.open, Members: map[string]notification.Counters{}}
	if u.transit.Site != "" {
		v := u.transit
		r.Transit = &v
	}
	for key, v := range u.totals {
		if key[1] != channel {
			continue
		}
		r.Members[key[0]] = notification.Counters{Attempts: v.Attempts, Delivered: v.Delivered, Accepted: v.Accepted, SentBytes: v.SentBytes}
		r.Attempts += v.Attempts
		r.Delivered += v.Delivered
		r.Accepted += v.Accepted
		r.SentBytes += v.SentBytes
	}
	r.Instance = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/pool/%d", u.instance, u.attempts-r.Attempts))))
	return r
}
