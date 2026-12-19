package domain

import "time"

// A segment is an ordered conditional append. Two entrances can race at the
// same prefix. Only the first committed extension of that prefix takes effect.
const SegmentLimit = 256

// Combine at most four adjacent segments for one local search visibility
// barrier. The workspace delivery limit may require a smaller group.
const ProjectionLimit = 4 * SegmentLimit

// The previous immutable contract omitted this setting.
func (p Plan) SegmentCapacity() int { return max(SegmentLimit, p.EventsPerSegment) }

// AdmissionWindow bounds an intake turn, not a log entry. At most two
// contracted high-volume segments may share the same publication proof.
func (p Plan) AdmissionWindow() int {
	n := p.SegmentCapacity()
	if n == SegmentLimit {
		return n
	}
	return max(n, min(2*n, ProjectionLimit, int(p.MaxPending)))
}

type Segment struct {
	Through  int64     `json:"through"`
	Previous string    `json:"previous"`
	At       time.Time `json:"at"`
	Events   []Event   `json:"events"`
	Digest   string    `json:"digest"`
}

// ConfirmedBy requires the exact verified end of the proposed chain.
// The final commitment binds every receipt through its predecessor.
func (s Segment) ConfirmedBy(at Recovery) bool {
	return len(s.Events) > 0 && s.Digest != "" && s.Through >= 0 && at.Through > s.Through &&
		at.Through-s.Through == int64(len(s.Events)) && at.Digest == s.Digest
}

func (s Segment) Replay(source Source, p Plan, h Head) ([]Record, error) {
	if !p.Segmented || s.At.IsZero() || s.Through < 0 || len(s.Events) == 0 || len(s.Events) > p.SegmentCapacity() {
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
	// The proposer always starts with an empty queue. A returning site
	// may already hold committed events awaiting local publication.
	if h.Pending > 0 && h.Pending+int64(len(s.Events)) > min(p.MaxPending, ProjectionLimit) {
		return nil, Backlog
	}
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
