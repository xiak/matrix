// Package domain owns accepted application events, immutable receipts and plan limits.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"time"
)

var (
	Invalid     = errors.New("invalid audit input")
	Denied      = errors.New("source or workspace unavailable")
	Conflict    = errors.New("event identity conflict")
	Exhausted   = errors.New("daily event allowance exhausted")
	RateLimited = errors.New("event peak allowance exhausted")
	Backlog     = errors.New("pending delivery capacity exhausted")
	Corrupt     = errors.New("invalid retained chain")
	identifier  = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
)

func ValidID(v string) bool { return identifier.MatchString(v) }

// Event is the closed v1 application payload. Only references are accepted.
type Event struct {
	ID          string `json:"eventId"`
	OccurredAt  string `json:"occurredAt"`
	Actor       string `json:"actorRef"`
	Action      string `json:"action"`
	Target      string `json:"targetRef"`
	Outcome     string `json:"outcome"`
	Correlation string `json:"correlationId"`
}

type Plan struct {
	EventsPerSegment  int    `json:"eventsPerSegment,omitempty"`
	Segmented         bool   `json:"segmented,omitempty"`
	Tier              string `json:"tier,omitempty"`
	RetentionDays     int    `json:"retentionDays"`
	EventsPerSecond   int64  `json:"eventsPerSecond"`
	ConcurrentQueries int    `json:"concurrentQueries"`
	MaxExport         int    `json:"maxExport"`
	Revision          string `json:"revision"`
	EventsPerDay      int64  `json:"eventsPerDay"`
	MaxEventBytes     int    `json:"maxEventBytes"`
	MaxPending        int64  `json:"maxPending"`
}

func (p Plan) Valid() bool {
	return (p.EventsPerSegment == 0 || p.Segmented && p.EventsPerSegment >= SegmentLimit && p.EventsPerSegment <= ProjectionLimit && int64(p.EventsPerSegment) <= p.MaxPending) && (p.Tier == "" || p.Tier == "basic" || p.Tier == "professional" || p.Tier == "enterprise") && ValidID(p.Revision) && p.EventsPerDay > 0 && (p.EventsPerDay <= 4096 || p.Segmented) && (!p.Segmented || (p.MaxExport == 0 && (p.Tier == "basic" || p.Tier == "professional"))) &&
		p.MaxEventBytes > 0 && p.MaxEventBytes <= 4096 && p.MaxPending > 0 && p.MaxPending <= 4096 &&
		p.RetentionDays >= 1 && p.RetentionDays <= 3650 && p.EventsPerSecond > 0 && p.EventsPerSecond <= 4096 &&
		p.ConcurrentQueries > 0 && p.ConcurrentQueries <= 32 && p.MaxExport >= 0 && p.MaxExport <= 4096
}

// A resize cannot silently move a customer between isolation boundaries.
// Existing individually provisioned subscriptions predate named tiers.
func (p Plan) PermitsSearch(configured, shared bool) bool {
	switch p.Tier {
	case "basic", "professional":
		return configured && shared
	case "enterprise":
		return configured && !shared
	case "":
		return !shared
	}
	return false
}

type Source struct {
	Space   string
	ID      string
	Actions []string
}

type Head struct {
	Sequence, Used, Bytes, Pending, Confirmed, ThisSecond int64
	Previous                                              string
}

type Receipt struct {
	Space    string    `json:"workspace"`
	Source   string    `json:"source"`
	EventID  string    `json:"eventId"`
	Sequence int64     `json:"sequence"`
	Received time.Time `json:"receivedAt"`
	Plan     string    `json:"planRevision"`
	Bytes    int       `json:"eventBytes"`
	Content  string    `json:"contentDigest"`
	Previous string    `json:"previousDigest"`
	Digest   string    `json:"digest"`
}

func sum(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

// Fixed v1 fields, order, UTC precision and domain separator are part of the
// evidence contract. Changing that encoding requires a new evidence version.
func (r Receipt) commitment() string {
	r.Digest = ""
	raw, _ := json.Marshal(r)
	return sum(append([]byte("matrix/business-audit/receipt/v1\x00"), raw...))
}

func (r Receipt) Matches(e Event) bool {
	data, _ := json.Marshal(e)
	return r.EventID == e.ID && r.Bytes == len(data) && r.Content == sum(data) && r.Sequence > 0 &&
		r.Digest == r.commitment()
}

func Accept(source Source, plan Plan, head Head, prior *Receipt, e Event, now time.Time) (Receipt, error) {
	if !plan.Valid() || !ValidID(source.Space) || !ValidID(source.ID) || !ValidID(e.ID) || !ValidID(e.Correlation) || !ValidID(e.Actor) || !ValidID(e.Action) || !ValidID(e.Target) ||
		(e.Outcome != "success" && e.Outcome != "failure" && e.Outcome != "denied") {
		return Receipt{}, Invalid
	}
	if _, err := time.Parse(time.RFC3339Nano, e.OccurredAt); err != nil || len(e.OccurredAt) > 35 {
		return Receipt{}, Invalid
	}
	if !slices.Contains(source.Actions, e.Action) {
		return Receipt{}, Denied
	}
	if prior != nil {
		if prior.Space != source.Space || prior.Source != source.ID || !prior.Matches(e) {
			return Receipt{}, Conflict
		}
		return *prior, nil
	}
	if head.Sequence < 0 || head.Sequence == math.MaxInt64 || (head.Sequence == 0) != (head.Previous == "") || head.Used < 0 || head.Pending < 0 {
		return Receipt{}, Corrupt
	}
	data, _ := json.Marshal(e)
	if len(data) > plan.MaxEventBytes {
		return Receipt{}, Invalid
	}
	if head.Used >= plan.EventsPerDay {
		return Receipt{}, Exhausted
	}
	if head.ThisSecond >= plan.EventsPerSecond {
		return Receipt{}, RateLimited
	}
	if !plan.Segmented && head.Sequence >= 4096 || head.Pending >= plan.MaxPending {
		return Receipt{}, Backlog
	}
	r := Receipt{Space: source.Space, Source: source.ID, EventID: e.ID, Sequence: head.Sequence + 1, Received: now.UTC().Truncate(time.Microsecond),
		Plan: plan.Revision, Bytes: len(data), Content: sum(data), Previous: head.Previous}
	r.Digest = r.commitment()
	return r, nil
}
