package usecase

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

var QueryBusy = errors.New("concurrent query capacity reached")

type Identity interface {
	Authorize(context.Context, string, domain.Permission) (domain.Principal, error)
}
type Retention interface {
	Active(context.Context) (domain.Subscription, error)
	Records(context.Context, string) ([]domain.Record, error)
}
type Witness interface {
	Read(string, string) (*domain.Checkpoint, error)
}
type IndexView interface {
	Visible(context.Context, []domain.Record) (int, error)
}

// Copies of a reviewer (including the exporter) share the same gate in
// the single serving process for this enterprise.
type QuerySlots struct{ running atomic.Int32 }
type Reviewer struct {
	Slots     *QuerySlots
	Space     string
	Sources   []string
	Identity  Identity
	Store     Retention
	Index     IndexView
	Witness   Witness
	CursorKey []byte
}

type Query struct {
	Filter domain.Filter `json:"filter"`
	Limit  int           `json:"limit"`
	Cursor string        `json:"cursor,omitempty"`
}

type Page struct {
	Through  int64           `json:"through"`
	Visible  int64           `json:"visibleThrough"`
	Verified int64           `json:"verifiedThrough"`
	Matched  int             `json:"matched"`
	Outcomes map[string]int  `json:"outcomes"`
	Rows     []domain.Record `json:"rows"`
	digest   string
	Next     string `json:"next,omitempty"`
}

type position struct {
	Through int64
	Offset  int
	Digest  string
}

func (r Reviewer) cursor(p domain.Principal, q Query, v position) string {
	raw, _ := json.Marshal(v)
	q.Cursor = ""
	scope, _ := json.Marshal([]any{r.Space, p, q})
	h := hmac.New(sha256.New, r.CursorKey)
	h.Write(scope)
	h.Write(raw)
	return base64.RawURLEncoding.EncodeToString(append(raw, h.Sum(nil)...))
}

func (r Reviewer) position(p domain.Principal, q Query) (position, error) {
	if q.Cursor == "" {
		return position{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(q.Cursor)
	var v position
	if err != nil || len(raw) <= 32 || len(raw) > 512 || json.Unmarshal(raw[:len(raw)-32], &v) != nil ||
		v.Offset < 1 || v.Through <= 0 || !hmac.Equal([]byte(r.cursor(p, q, v)), []byte(q.Cursor)) {
		return position{}, domain.Denied
	}
	return v, nil
}

func (r Reviewer) review(ctx context.Context, f domain.Filter, bound position) (Page, error) {
	if !f.Valid() || !slices.Contains(r.Sources, f.Source) {
		return Page{}, domain.Invalid
	}
	s, err := r.Store.Active(ctx)
	if err != nil || r.Slots == nil {
		return Page{}, domain.Denied
	}
	active := r.Slots.running.Add(1)
	defer r.Slots.running.Add(-1)
	if int(active) > s.Terms.ConcurrentQueries {
		return Page{}, QueryBusy
	}
	records, err := r.Store.Records(ctx, f.Source)
	if err != nil {
		return Page{}, err
	}
	anchor, err := r.Witness.Read(r.Space, f.Source)
	if err != nil {
		return Page{}, err
	}
	trusted, err := domain.Inspect(r.Space, f.Source, records, anchor)
	if err != nil {
		return Page{}, err
	}
	if bound.Through > 0 {
		if bound.Through > int64(len(records)) || records[bound.Through-1].Receipt.Digest != bound.Digest {
			return Page{}, domain.Corrupt
		}
		records = records[:bound.Through]
	}
	visible, err := r.Index.Visible(ctx, records)
	if errors.Is(err, domain.Corrupt) || visible < 0 || visible > len(records) {
		return Page{}, domain.Corrupt
	}
	// Partial results have an explicit boundary. An empty search cannot certify
	// completeness when a read timed out or the index is behind.
	if err != nil && visible == 0 && len(records) > 0 {
		return Page{}, Pending
	}
	result := Page{Through: int64(len(records)), Verified: min(trusted, int64(len(records))), Visible: int64(visible), Rows: []domain.Record{}, Outcomes: map[string]int{}}
	for _, v := range records[:visible] {
		if f.Matches(v) {
			result.Rows = append(result.Rows, v)
			result.Outcomes[v.Event.Outcome]++
		}
	}
	if len(records) > 0 {
		result.digest = records[len(records)-1].Receipt.Digest
	}
	if current, err := r.Store.Active(ctx); err != nil || current != s {
		return Page{}, domain.Denied
	}
	result.Matched = len(result.Rows)
	return result, nil
}

func (r Reviewer) Search(ctx context.Context, token string, q Query) (Page, error) {
	actor, err := r.Identity.Authorize(ctx, token, domain.InspectEvidence)
	if err != nil {
		return Page{}, domain.Denied
	}
	if q.Limit < 1 || q.Limit > 100 || len(r.CursorKey) < 32 {
		return Page{}, domain.Invalid
	}
	bound, err := r.position(actor, q)
	if err != nil {
		return Page{}, err
	}
	page, err := r.review(ctx, q.Filter, bound)
	if err != nil {
		return Page{}, err
	}
	if bound.Offset > page.Matched {
		return Page{}, Pending
	}
	end := min(page.Matched, bound.Offset+q.Limit)
	if end < page.Matched {
		// Freeze the end of the contiguous snapshot, even when the last
		// evidence record was excluded by a business filter.
		if page.Visible != page.Through {
			return Page{}, Pending
		}
		page.Next = r.cursor(actor, q, position{page.Through, end, page.digest})
	}
	page.Rows = page.Rows[bound.Offset:end]
	if current, err := r.Identity.Authorize(ctx, token, domain.InspectEvidence); err != nil || current != actor {
		return Page{}, domain.Denied
	}
	return page, nil
}
