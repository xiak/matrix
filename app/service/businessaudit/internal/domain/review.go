package domain

import "time"

// A Checkpoint comes from the independent verifier. Reading a digest from
// the retention database alone never establishes a trusted boundary.
type Checkpoint struct {
	Space   string    `json:"workspace"`
	Source  string    `json:"source"`
	Through int64     `json:"through"`
	Digest  string    `json:"digest"`
	Issued  time.Time `json:"issuedAt"`
}

type Filter struct {
	Source  string     `json:"source"`
	Action  string     `json:"action,omitempty"`
	Actor   string     `json:"actorRef,omitempty"`
	Target  string     `json:"targetRef,omitempty"`
	Outcome string     `json:"outcome,omitempty"`
	From    *time.Time `json:"from,omitempty"`
	Before  *time.Time `json:"before,omitempty"`
}

func (f Filter) Valid() bool {
	for _, id := range []string{f.Actor, f.Action, f.Target} {
		if id != "" && !ValidID(id) {
			return false
		}
	}
	return ValidID(f.Source) && (f.Outcome == "" || f.Outcome == "success" || f.Outcome == "failure" || f.Outcome == "denied") && (f.From == nil || f.Before == nil || f.From.Before(*f.Before))
}

func (f Filter) Matches(r Record) bool {
	e := r.Event
	when, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
	return err == nil && f.Source == r.Receipt.Source && (f.Action == "" || f.Action == e.Action) && (f.Actor == "" || f.Actor == e.Actor) &&
		(f.Target == "" || f.Target == e.Target) && (f.Outcome == "" || f.Outcome == e.Outcome) &&
		(f.From == nil || !when.Before(*f.From)) && (f.Before == nil || when.Before(*f.Before))
}

// Inspect verifies every link including records excluded by a customer's
// filters. A valid but older checkpoint only covers its signed prefix.
func Inspect(space, source string, records []Record, anchor *Checkpoint) (int64, error) {
	previous := ""
	for i, r := range records {
		if !r.Follows(space, source, int64(i+1), previous) {
			return 0, Corrupt
		}
		previous = r.Receipt.Digest
	}
	if anchor == nil {
		return 0, nil
	}
	if anchor.Space != space || anchor.Source != source || anchor.Through <= 0 || anchor.Through > int64(len(records)) ||
		records[anchor.Through-1].Receipt.Digest != anchor.Digest || anchor.Issued.IsZero() ||
		anchor.Issued.Before(records[anchor.Through-1].Receipt.Received) {
		return 0, Corrupt
	}
	return anchor.Through, nil
}
