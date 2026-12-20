package elk

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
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
	size := len(ids)
	if p.cfg.Shared != nil && index == p.cfg.Shared.Transit {
		size = min(domain.ProjectionLimit, size*relaySize)
	}
	// A final bulk document only contains submission. Ask for its original
	// bytes so the verifier can compare the exact encoding without an
	// intermediate source rewrite. The Logstash index has other fields.
	path := p.cfg.Search + "/" + index + "/_mget"
	if index != p.cfg.Index {
		path += "?_source=submission"
	}
	code, raw, e := p.exchange(ctx, "POST", path, a, b, int64(size)*8192+8192)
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

// A byte-for-byte match with the complete known document requires no
// second decode. Elasticsearch may reformat _source, so compare such
// responses with the same closed schema and identity rules as before.
func exactSubmission(raw json.RawMessage, id string, r domain.Record) bool {
	if len(raw) > 8192 {
		return false
	}
	expected := submission{id, r}
	if canonical, err := json.Marshal(expected); err == nil && bytes.Equal(canonical, raw) {
		return true
	}
	var got submission
	return contractjson.DecodeObjectBytes(raw, 8192, &got) == nil && got == expected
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
		if !exactSubmission(d.Source.Submission, ids[i], rows[i]) {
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

// Logstash transports opaque groups. Every event still carries its own
// tenant- and document-bound ciphertext. Group identity and membership
// follow the persisted delivery page, never the subset left after a partial write.
const relaySize = 32

// Logstash requires a record. Only this low-cardinality marker belongs
// in its flattened mapping. The ciphertext stays in the unmapped part
// of submission, still present in _source for authenticated readback.
const groupFormat = "sealed-group-v2"

type sealedGroup struct {
	ID     string `json:"documentId"`
	Record struct {
		Format string `json:"format"`
	} `json:"record"`
	Sealed [][]byte `json:"sealed"`
}

func (q Shared) groupID(index string, ids []string) (string, error) {
	k, _, _, err := q.binding(index, "audit-group/v1/"+strings.Join(ids, "/"))
	return k, err
}

func (q Shared) group(index, key string, rows []domain.Record) (sealedGroup, error) {
	g := sealedGroup{ID: key, Sealed: make([][]byte, 0, len(rows))}
	g.Record.Format = groupFormat
	for _, r := range rows {
		e, err := q.seal(index, r)
		if err != nil {
			return sealedGroup{}, err
		}
		g.Sealed = append(g.Sealed, e.Record.Sealed)
	}
	return g, nil
}

func (q Shared) verifyGroup(index string, d document, rows []domain.Record) error {
	var g sealedGroup
	if contractjson.DecodeObjectBytes(d.Source.Submission, relaySize*8192, &g) != nil {
		// A restart during upgrade may find a create-only group that
		// was already delivered. Require the complete previous shape,
		// with the same group ID, membership and per-event proof.
		var pending struct {
			ID     string `json:"documentId"`
			Record struct {
				Sealed [][]byte `json:"sealed"`
			} `json:"record"`
		}
		if contractjson.DecodeObjectBytes(d.Source.Submission, relaySize*8192, &pending) != nil {
			return domain.Corrupt
		}
		g.ID, g.Sealed = pending.ID, pending.Record.Sealed
	} else if g.Record.Format != groupFormat {
		return domain.Corrupt
	}
	if g.ID != d.ID || len(g.Sealed) != len(rows) {
		return domain.Corrupt
	}
	for i, r := range rows {
		id := r.DocumentID()
		_, aad, aead, err := q.binding(index, id)
		if err != nil {
			return err
		}
		// The ordered group already binds the document IDs. Authenticate
		// each ciphertext against its own tenant, index and document, then
		// compare the whole plaintext to the validated record. Older formatted
		// payloads still go through the closed-schema decoder.
		sealed := g.Sealed[i]
		if len(sealed) < aead.Overhead() || r.Receipt.Space != q.Space || !r.Receipt.Matches(r.Event) {
			return domain.Corrupt
		}
		raw, err := aead.Open(nil, nil, sealed, aad)
		if err != nil || len(raw) > 32768 {
			return domain.Corrupt
		}
		if canonical, err := json.Marshal(r); err == nil && bytes.Equal(raw, canonical) {
			continue
		}
		var actual domain.Record
		if contractjson.DecodeObjectBytes(raw, 32768, &actual) != nil || actual != r {
			return domain.Corrupt
		}
	}
	return nil
}

func (p *Projection) transfer(ctx context.Context, keys []string, rows []domain.Record) error {
	q := p.cfg.Shared
	waiting := make([]int, len(keys))
	for i := range waiting {
		waiting[i] = i
	}
	for round := 0; len(waiting) > 0; round++ {
		ids := make([]string, len(waiting))
		for i, j := range waiting {
			ids[i] = keys[j]
		}
		docs, err := p.getBatch(ctx, q.Transit, q.Transfer, ids)
		if err != nil {
			return err
		}
		var outgoing []sealedGroup
		next := waiting[:0]
		for i, d := range docs {
			j := waiting[i]
			start := j * relaySize
			group := rows[start:min(start+relaySize, len(rows))]
			if *d.Found {
				if err = q.verifyGroup(p.cfg.Index, d, group); err != nil {
					return err
				}
				continue
			}
			next = append(next, j)
			if round == 0 {
				g, err := q.group(p.cfg.Index, keys[j], group)
				if err != nil {
					return err
				}
				outgoing = append(outgoing, g)
			}
		}
		if len(next) == 0 {
			return nil
		}
		waiting = next
		if len(outgoing) > 0 {
			payload, err := json.Marshal(outgoing)
			if err != nil {
				return err
			}
			code, _, err := p.request(ctx, "POST", p.cfg.Input+"/", p.cfg.Ingest, payload)
			if err != nil || code != 200 {
				return unavailable
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(min(15+round*5, 60)) * time.Millisecond):
		}
	}
	return nil
}

// ProjectBatch retains the independent Logstash path and tenant authorities.
// The returned verification can run alongside the independent search
// proof. Only a matching real-time read can release transport copies.
func (p *Projection) ProjectBatch(ctx context.Context, rows []domain.Record) (func(context.Context) error, error) {
	q := p.cfg.Shared
	if q == nil || len(rows) == 0 || len(rows) > domain.ProjectionLimit {
		return nil, domain.Invalid
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		if r.Receipt.Space != q.Space || !r.Receipt.Matches(r.Event) {
			return nil, domain.Denied
		}
		ids[i] = r.DocumentID()
	}
	var relay []string
	for i := 0; i < len(rows); i += relaySize {
		key, err := q.groupID(p.cfg.Index, ids[i:min(i+relaySize, len(rows))])
		if err != nil {
			return nil, err
		}
		relay = append(relay, key)
	}
	missing, e := p.existing(ctx, ids, rows)
	if e != nil {
		return nil, e
	}
	if len(missing) > 0 {
		if e = p.transfer(ctx, relay, rows); e != nil {
			return nil, e
		}
		dest := make([]string, len(missing))
		records := make([]domain.Record, len(missing))
		for i, k := range missing {
			dest[i] = ids[k]
			records[i] = rows[k]
		}
		if e = p.bulk(ctx, dest, records); e != nil {
			return nil, e
		}
	}
	return func(ctx context.Context) error {
		if len(missing) > 0 {
			absent, err := p.existing(ctx, ids, rows)
			if err != nil {
				return err
			}
			if len(absent) != 0 {
				return unavailable
			}
		}
		return p.bulk(ctx, relay, nil)
	}, nil
}
