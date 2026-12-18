package domain

import "time"

// Epoch is the source reservation fence. The operator alone advances the
// route. Only the serving process can attest visibility through its own path.
type Route struct {
	Binding    string    `json:"binding"`
	Epoch      int64     `json:"epoch"`
	Generation int64     `json:"generation"`
	Deadline   time.Time `json:"deadline"`
	State      string    `json:"state"`
}

type ProjectionReply struct {
	Epoch  int64 `json:"epoch"`
	Count  int64 `json:"count"`
	Failed bool  `json:"failed"`
}

// Decide under the admission lock. The ledger is append-only, so an
// exhaustive verified prefix with exactly this many rows covers the cut.
func (r Route) Decide(now time.Time, s Subscription, reply ProjectionReply, rows int64) string {
	if r.State != "copying" {
		return r.State
	}
	if !now.Before(r.Deadline) || s.State != "active" || s.Generation != r.Generation {
		return "aborted"
	}
	if reply.Epoch != r.Epoch {
		return "copying"
	}
	if reply.Failed || reply.Count < 0 || reply.Count > rows {
		return "aborted"
	}
	if rows > 0 && reply.Count == rows {
		return "committed"
	}
	return "copying"
}
