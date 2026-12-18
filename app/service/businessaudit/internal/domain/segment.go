package domain

import "time"

// A segment is an ordered conditional append. Two entrances can race at the
// same prefix. Only the first committed extension of that prefix takes effect.
const SegmentLimit = 256

type Segment struct {
	Through  int64     `json:"through"`
	Previous string    `json:"previous"`
	At       time.Time `json:"at"`
	Events   []Event   `json:"events"`
	Digest   string    `json:"digest"`
}

func (s Segment) Replay(source Source, p Plan, h Head) ([]Record, error) {
	if !p.Segmented || s.At.IsZero() || s.Through < 0 || len(s.Events) == 0 || len(s.Events) > SegmentLimit {
		return nil, Corrupt
	}
	if s.Through < h.Sequence {
		return nil, nil
	}
	if s.Through != h.Sequence || s.Previous != h.Previous {
		return nil, Corrupt
	}
	rows := make([]Record, 0, len(s.Events))
	seen := map[string]bool{}
	// Delivery queues are local. The proposer enforces its backlog. Followers
	// apply only one segment at a time, after draining the preceding one.
	for _, e := range s.Events {
		if seen[e.ID] {
			return nil, Corrupt
		}
		r, err := Accept(source, p, h, nil, e, s.At)
		if err != nil {
			return nil, Corrupt
		}
		rows = append(rows, Record{Event: e, Receipt: r})
		seen[e.ID] = true
		h.Include(r)
	}
	if s.Digest != h.Previous {
		return nil, Corrupt
	}
	return rows, nil
}

func (h *Head) Include(r Receipt) {
	h.Previous = r.Digest
	h.Sequence = r.Sequence
	h.Used++
	h.Pending++
	h.ThisSecond++
}
