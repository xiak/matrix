// Package archive owns the coverage of one approved Audit chain. Its native
// sequence and the order of archival are independent, especially after repair.
package archive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
)

var (
	// Only a proven transport outage permits single-site continuity.
	ErrOffline  = errors.New("archive site offline")
	ErrConflict = errors.New("archive evidence conflict")
	ErrDenied   = errors.New("archive authority denied")
	ErrUnproven = errors.New("archive protection not proven")
	token       = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$")
)

const MaxBytes = 50 << 20
const MaxRows = 10000
const Window = 5 * time.Minute

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Binding is installed, never selected by a producer or supplied by a log row.
// Each alias denotes one chain, residency, classification and custody policy.
type Binding struct {
	Alias, Policy, Keys, Target string
	Epoch                       uint64
	RetainSeconds               int64
}

func (b Binding) Valid() bool {
	return token.MatchString(b.Alias) && token.MatchString(b.Policy) && len(b.Keys) == 64 && len(b.Target) == 64 && b.Epoch > 0 && b.RetainSeconds >= 60 && b.RetainSeconds <= 3155760000
}

type Gap struct {
	Sequence       uint64
	Hash, Previous string
	Original       uint64
	Detected       time.Time
	Operation      string
}

// Head.High is the highest examined source sequence. Only Prefix is complete.
type Head struct {
	Number, High, Prefix uint64
	Hash, Link           string
	Closed               time.Time
	Gaps                 []Gap `json:",omitempty"`
}

type Request struct {
	ID, Kind, Reason, Approval string
	Limit                      int
	Withhold                   []uint64 `json:",omitempty"`
	Repair                     uint64   `json:",omitempty"`
}

func (r Request) Validate(h Head) error {
	if !token.MatchString(r.ID) || !token.MatchString(r.Reason) || !token.MatchString(r.Approval) {
		return ErrDenied
	}
	switch r.Kind {
	case "normal", "late":
		if r.Repair != 0 || r.Limit < 1 || r.Limit > MaxRows || len(r.Withhold) >= r.Limit || len(r.Withhold)+len(h.Gaps) > 256 {
			return ErrConflict
		}
		if r.Kind == "late" && h.Number == 0 {
			return ErrConflict
		}
		for i, v := range r.Withhold {
			if v <= h.High || v > h.High+uint64(r.Limit) || i > 0 && v <= r.Withhold[i-1] {
				return ErrConflict
			}
		}
	case "recovery":
		if r.Repair == 0 || len(r.Withhold) > 0 || r.Limit != 1 || !slices.ContainsFunc(h.Gaps, func(g Gap) bool { return g.Sequence == r.Repair }) {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	return nil
}

type WindowPlan struct {
	Binding                     Binding
	Request                     Request
	Number, First, Last, Prefix uint64
	Count, Size                 int
	SHA256, Previous, Day       string
	SealedAt, RetainUntil       time.Time
	Missing                     []Gap `json:",omitempty"`
	Restores                    *Gap  `json:",omitempty"`
}

// Cut selects the largest bounded prefix of the approved range. The
// installer may request an earlier close, but cannot enlarge a window.
func Cut(rows []audit.AuditRecord) ([]audit.AuditRecord, error) {
	size := 0
	for i, r := range rows {
		if !r.IngestedAt.Before(rows[0].IngestedAt.Add(Window)) {
			return rows[:i], nil
		}
		data, err := json.Marshal(r)
		if err != nil || len(data) >= MaxBytes {
			return nil, ErrConflict
		}
		if size+len(data)+1 > MaxBytes {
			return rows[:i], nil
		}
		size += len(data) + 1
	}
	return rows, nil
}

// Seal verifies even the rows deliberately held back for investigation.
// A missing or corrupt authoritative row is never treated as an approved gap.
func Seal(chain authority.ChainID, b Binding, h Head, r Request, at time.Time, rows []audit.AuditRecord) (WindowPlan, []byte, error) {
	var p WindowPlan
	if !b.Valid() || r.Validate(h) != nil || at.IsZero() || at.Before(h.Closed) || len(rows) == 0 || len(rows) > r.Limit || chain.TenantID() == "" {
		return p, nil, ErrConflict
	}
	p = WindowPlan{Binding: b, Request: r, Number: h.Number + 1, Previous: h.Link, SealedAt: at.UTC(), RetainUntil: at.UTC().Truncate(time.Second).Add(time.Duration(b.RetainSeconds+1) * time.Second), Missing: slices.Clone(h.Gaps)}
	c := authority.Checkpoint{ChainID: chain, Sequence: h.High, RecordHash: h.Hash}
	if h.High == 0 {
		c.RecordHash = authority.GenesisHash
	}
	if r.Kind == "recovery" {
		for i, g := range p.Missing {
			if g.Sequence == r.Repair {
				if rows[0].Sequence != g.Sequence || rows[0].RecordHash != g.Hash {
					return p, nil, ErrConflict
				}
				p.Restores = &g
				p.Missing = slices.Delete(p.Missing, i, i+1)
				c.Sequence = g.Sequence - 1
				c.RecordHash = g.Previous
				break
			}
		}
	}
	if _, err := authority.VerifyChain(c, rows); err != nil {
		return p, nil, ErrConflict
	}
	p.First, p.Last = rows[0].Sequence, rows[len(rows)-1].Sequence
	if len(r.Withhold) > 0 && r.Withhold[len(r.Withhold)-1] > p.Last {
		return p, nil, ErrConflict
	}
	var body []byte
	for _, v := range rows {
		if r.Kind == "late" && !v.Event.OccurredAt.Before(h.Closed) {
			return p, nil, ErrConflict
		}
		if slices.Contains(r.Withhold, v.Sequence) {
			p.Missing = append(p.Missing, Gap{v.Sequence, v.RecordHash, v.PreviousHash, p.Number, p.SealedAt, r.ID})
			continue
		}
		line, err := json.Marshal(v)
		if err != nil || len(body)+len(line)+1 > MaxBytes {
			return p, nil, ErrConflict
		}
		body = append(append(body, line...), '\n')
		day := v.Event.OccurredAt.UTC().Format("2006-01-02")
		if p.Count == 0 {
			p.Day = day
		} else if p.Day != day {
			p.Day = "multiple"
		}
		p.Count++
	}
	if p.Count == 0 {
		return p, nil, ErrConflict
	}
	p.Prefix = max(h.High, p.Last)
	if len(p.Missing) > 0 {
		p.Prefix = p.Missing[0].Sequence - 1
	}
	p.Size, p.SHA256 = len(body), Digest(body)
	return p, body, nil
}

// Objects are identified by immutable version, length and checksum. No
// restore or reconciliation is allowed to fall back to a latest object.
type Version struct {
	Key, ID, SHA256 string
	Size            int
}

// SoleVersion distinguishes a vacant name from an ambiguous or mutable
// version. A unique ID is only a candidate, never proof of its contents.
func SoleVersion(ids []string) (string, error) {
	if len(ids) == 0 {
		return "", nil
	}
	if len(ids) != 1 || ids[0] == "" || ids[0] == "null" {
		return "", ErrUnproven
	}
	return ids[0], nil
}

type Proof struct {
	Mode  string
	Until time.Time
	Hold  bool
}

func (v Version) Check(body []byte, p Proof, until time.Time) error {
	if v.Key == "" || v.ID == "" || v.ID == "null" || len(body) != v.Size || Digest(body) != v.SHA256 || !p.Protects(until) {
		return ErrUnproven
	}
	return nil
}

// CheckClock guards the hand-off between independent database, storage and
// process clocks. An unavailable reference is not an indication of freshness.
func CheckClock(local, observed time.Time) error {
	if local.IsZero() || observed.IsZero() || local.Sub(observed).Abs() > 5*time.Second {
		return ErrUnproven
	}
	return nil
}

// SamePartition excludes credentials but pins custody, residency and retention.
func (b Binding) SamePartition(other Binding) bool {
	b.Epoch, b.Keys = other.Epoch, other.Keys
	return b == other
}

func (b Binding) Follows(previous Binding) bool {
	return b.Valid() && previous.Valid() && b.SamePartition(previous) &&
		(b == previous || b.Epoch == previous.Epoch+1 && b.Keys != previous.Keys)
}

func Renewal(now, until time.Time, seconds int64) (time.Time, bool) {
	term := time.Duration(seconds) * time.Second
	if until.After(now.Add(term / 3)) {
		return time.Time{}, false
	}
	return now.UTC().Truncate(time.Second).Add(term + time.Second), true
}

func (p Proof) Protects(until time.Time) bool {
	return p.Mode == "COMPLIANCE" && !until.IsZero() && !p.Until.Before(until) && p.Hold
}

// Pairing is an explicit, ordered placement decision. A single bucket
// registration cannot silently grant permission to copy to another site.
func PairedTarget(primary, secondary string) string {
	if len(primary) != 64 || len(secondary) != 64 || primary == secondary {
		return ""
	}
	return Digest([]byte("matrix.audit.pair.v1\x00" + primary + "\x00" + secondary))
}

type Locations [2]string

func (l Locations) ID() string {
	if l == (Locations{}) || l[0] == "null" || l[1] == "null" {
		return ""
	}
	value, _ := json.Marshal(l)
	return string(value)
}
func ParseLocations(id string) (Locations, error) {
	var l Locations
	if id == "" || json.Unmarshal([]byte(id), &l) != nil || l.ID() != id {
		return Locations{}, ErrUnproven
	}
	return l, nil
}
