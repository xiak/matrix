package elk

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type document struct {
	ID     string `json:"_id"`
	Index  string `json:"_index"`
	Found  *bool  `json:"found"`
	Source struct {
		Submission json.RawMessage `json:"submission"`
	} `json:"_source"`
}

// Multi-get is ordered. Reject partial errors, aliases and substituted IDs.
func (p *Projection) getBatch(ctx context.Context, index string, a Access, ids []string) ([]document, error) {
	b, _ := json.Marshal(map[string][]string{"ids": ids})
	code, raw, e := p.exchange(ctx, "POST", p.cfg.Search+"/"+index+"/_mget?_source=submission", a, b, int64(len(ids))*8192+8192)
	var result struct {
		Docs []document `json:"docs"`
	}
	if e != nil || code != 200 || json.Unmarshal(raw, &result) != nil || len(result.Docs) != len(ids) {
		return nil, unavailable
	}
	for i, d := range result.Docs {
		if d.Found == nil {
			return nil, unavailable
		}
		if d.ID != ids[i] || d.Index != index {
			return nil, domain.Corrupt
		}
	}
	return result.Docs, nil
}

func (p *Projection) existing(ctx context.Context, ids []string, rows []domain.Record) ([]int, error) {
	docs, e := p.getBatch(ctx, p.cfg.Index, p.cfg.Verify, ids)
	if e != nil {
		return nil, e
	}
	var missing []int
	for i, d := range docs {
		if !*d.Found {
			missing = append(missing, i)
			continue
		}
		var v submission
		if contractjson.DecodeObjectBytes(d.Source.Submission, 8192, &v) != nil || v.ID != ids[i] || v.Record != rows[i] {
			return nil, domain.Corrupt
		}
	}
	return missing, nil
}

// The only two mutations are create-only final documents and removing
// verified transport copies. A successful HTTP status alone proves neither.
func (p *Projection) bulk(ctx context.Context, ids []string, rows []domain.Record) error {
	q := p.cfg.Shared
	op, index, a := "delete", q.Transit, q.Transfer
	if rows != nil {
		op, index, a = "create", p.cfg.Index, q.Append
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for i, id := range ids {
		if e := enc.Encode(map[string]any{op: map[string]string{"_id": id}}); e != nil {
			return e
		}
		if rows != nil {
			if e := enc.Encode(map[string]submission{"submission": {id, rows[i]}}); e != nil {
				return e
			}
		}
	}
	code, raw, e := p.exchange(ctx, "POST", p.cfg.Search+"/"+index+"/_bulk", a, b.Bytes(), int64(len(ids))*4096+8192)
	var result struct {
		Items []map[string]struct {
			ID     string `json:"_id"`
			Index  string `json:"_index"`
			Status int    `json:"status"`
			Result string `json:"result"`
		} `json:"items"`
	}
	if e != nil || code != 200 || json.Unmarshal(raw, &result) != nil || len(result.Items) != len(ids) {
		return unavailable
	}
	for i, m := range result.Items {
		v, ok := m[op]
		if !ok || len(m) != 1 || v.ID != ids[i] || v.Index != index {
			return domain.Corrupt
		}
		if op == "create" {
			if v.Status != 409 && (v.Status != 201 || v.Result != "created") {
				return unavailable
			}
		} else if !(v.Status == 200 && v.Result == "deleted" || v.Status == 404 && v.Result == "not_found") {
			return unavailable
		}
	}
	return nil
}

// ProjectBatch retains the independent Logstash path and tenant authorities.
// Retry after interruption reconciles the receiver before removing any copy.
func (p *Projection) ProjectBatch(ctx context.Context, rows []domain.Record) error {
	q := p.cfg.Shared
	if q == nil || len(rows) == 0 || len(rows) > domain.ProjectionLimit {
		return domain.Invalid
	}
	ids := make([]string, len(rows))
	relay := make([]string, len(rows))
	for i, r := range rows {
		if r.Receipt.Space != q.Space || !r.Receipt.Matches(r.Event) {
			return domain.Denied
		}
		ids[i] = r.DocumentID()
		k, _, _, e := q.binding(p.cfg.Index, ids[i])
		if e != nil {
			return e
		}
		relay[i] = k
	}
	missing, e := p.existing(ctx, ids, rows)
	if e != nil {
		return e
	}
	if len(missing) > 0 {
		keys := make([]string, len(missing))
		dest := make([]string, len(missing))
		records := make([]domain.Record, len(missing))
		for i, k := range missing {
			keys[i] = relay[k]
			dest[i] = ids[k]
			records[i] = rows[k]
		}
		// Poll only missing envelopes. A slow tail cannot cause repeated
		// decryption and validation of a whole window.
		waiting := make([]int, len(keys))
		for i := range waiting {
			waiting[i] = i
		}
		for round := 0; ; round++ {
			docs, e := p.getBatch(ctx, q.Transit, q.Transfer, keys)
			if e != nil {
				return e
			}
			var outgoing []envelope
			next := waiting[:0]
			pending := keys[:0]
			for j, d := range docs {
				i := waiting[j]
				if !*d.Found {
					next = append(next, i)
					pending = append(pending, keys[j])
					if round == 0 {
						sealed, e := q.seal(p.cfg.Index, records[i])
						if e != nil {
							return e
						}
						outgoing = append(outgoing, sealed)
					}
					continue
				}
				var sealed envelope
				if contractjson.DecodeObjectBytes(d.Source.Submission, 8192, &sealed) != nil {
					return domain.Corrupt
				}
				v, e := q.open(p.cfg.Index, dest[i], sealed)
				if e != nil || v != records[i] {
					return domain.Corrupt
				}
			}
			if len(pending) == 0 {
				break
			}
			waiting, keys = next, pending
			if len(outgoing) > 0 {
				b, e := json.Marshal(outgoing)
				if e != nil {
					return e
				}
				code, _, e := p.request(ctx, "POST", p.cfg.Input+"/", p.cfg.Ingest, b)
				if e != nil || code != 200 {
					return unavailable
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(55 * time.Millisecond):
			}
		}
		if e = p.bulk(ctx, dest, records); e != nil {
			return e
		}
		if missing, e = p.existing(ctx, ids, rows); e != nil {
			return e
		}
		if len(missing) != 0 {
			return unavailable
		}
	}
	return p.bulk(ctx, relay, nil)
}
