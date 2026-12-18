package domain

import "time"

// Epoch is the source reservation fence. The operator alone advances the
// route. Only the serving process can attest visibility through its own path.
type Route struct {
	Basis      string    `json:"basis,omitempty"`
	Stream     string    `json:"stream,omitempty"`
	Barrier    int64     `json:"barrier,omitempty"`
	Through    int64     `json:"through,omitempty"`
	Binding    string    `json:"binding"`
	Epoch      int64     `json:"epoch"`
	Generation int64     `json:"generation"`
	Deadline   time.Time `json:"deadline"`
	State      string    `json:"state"`
}

type ProjectionReply struct {
	Digest string `json:"digest,omitempty"`
	Epoch  int64  `json:"epoch"`
	Count  int64  `json:"count"`
	Failed bool   `json:"failed"`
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
	// A regional stream can stay busy forever. Every item beyond the
	// verified head is re-enqueued atomically with this decision.
	if r.Stream != "" {
		if !ValidID(r.Stream) || r.Barrier <= 0 || reply.Count < r.Barrier || len(reply.Digest) != 64 || rows-reply.Count > s.Terms.MaxPending {
			return "aborted"
		}
		return "committed"
	}
	if rows > 0 && reply.Count == rows {
		return "committed"
	}
	return "copying"
}
