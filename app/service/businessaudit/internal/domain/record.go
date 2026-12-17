package domain

import "encoding/json"

// Record is the exact body retained with the immutable receipt. External
// delivery never changes the evidence or creates another metering entry.
type Record struct {
	Receipt Receipt `json:"receipt"`
	Event   Event   `json:"event"`
}

// DocumentID includes the full stream identity. IDs may repeat across sources.
func (r Record) DocumentID() string {
	key, _ := json.Marshal(struct {
		Space, Source string
		Sequence      int64
	}{r.Receipt.Space, r.Receipt.Source, r.Receipt.Sequence})
	return sum(append([]byte("matrix/business-audit/document/v1\x00"), key...))
}

func (r Record) Follows(space, source string, seq int64, previous string) bool {
	c := r.Receipt
	return c.Space == space && c.Source == source && c.Sequence == seq && c.Previous == previous &&
		(seq == 1) == (previous == "") && c.Matches(r.Event)
}
