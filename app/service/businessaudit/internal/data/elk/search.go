package elk

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Search uses a separate read identity. The service computes the candidate
// IDs from the authorized stream, never from an external index selector.
type Search struct {
	projection *Projection
	access     Access
}

func (p *Projection) Reader(a Access) (Search, error) {
	if !domain.ValidID(a.Username) || strings.Contains(a.Username, ":") || a.Username == "elastic" || a.Username == p.cfg.Verify.Username ||
		a.Username == p.cfg.Ingest.Username || len(a.Password) < 32 || a.Password == p.cfg.Verify.Password || a.Password == p.cfg.Ingest.Password {
		return Search{}, domain.Invalid
	}
	return Search{p, a}, nil
}

// Visible returns the contiguous, fully matched prefix. _search may lag
// real-time document reads. An index response is never the evidence authority.
func (s Search) Visible(ctx context.Context, expected []domain.Record) (int, error) {
	p := s.projection
	matched := 0
	for len(expected) > 0 {
		chunk := expected[:min(max(12, p.window), len(expected))]
		ids := make([]string, len(chunk))
		positions := map[string]int{}
		for i, r := range chunk {
			ids[i] = r.DocumentID()
			positions[ids[i]] = i
		}
		bodyQuery := map[string]any{"size": len(ids), "query": map[string]any{"ids": map[string]any{"values": ids}}}
		// Only the verifier of our segmented, create-only destination reads
		// the original source. Review identities keep the restricted view.
		if p.cfg.Shared == nil || p.window != domain.ProjectionLimit || s.access != p.cfg.Verify {
			bodyQuery["_source"] = []string{"submission"}
		} else {
			// Only membership matters for publication. Reconstruct the
			// ordered prefix by ID below, and count the entire tenant index
			// separately in Complete. Review searches keep their own view.
			bodyQuery["sort"] = "_doc"
			bodyQuery["track_total_hits"] = false
		}
		data, _ := json.Marshal(bodyQuery)
		status, body, err := p.exchange(ctx, "POST", p.cfg.Search+"/"+p.cfg.Index+"/_search", s.access, data, int64(len(ids))*8192+8192)
		if err != nil || status != 200 {
			return matched, unavailable
		}
		var result struct {
			TimedOut bool                 `json:"timed_out"`
			Shards   struct{ Failed int } `json:"_shards"`
			Hits     struct {
				Hits []struct {
					ID     string `json:"_id"`
					Index  string `json:"_index"`
					Source struct {
						Submission json.RawMessage `json:"submission"`
					} `json:"_source"`
				}
			}
		}
		if json.Unmarshal(body, &result) != nil || result.TimedOut || result.Shards.Failed != 0 {
			return matched, unavailable
		}
		present := make([]bool, len(chunk))
		for _, hit := range result.Hits.Hits {
			i, ok := positions[hit.ID]
			if !ok || present[i] || hit.Index != p.cfg.Index || !exactSubmission(hit.Source.Submission, hit.ID, chunk[i]) {
				return matched, domain.Corrupt
			}
			present[i] = true
		}
		for _, ok := range present {
			if !ok {
				return matched, nil
			}
			matched++
		}
		expected = expected[len(chunk):]
	}
	return matched, nil
}

// The verifier can check search visibility before routing reviews or
// delivery. Caller-supplied queries still require a separate read identity.
func (p *Projection) Visible(ctx context.Context, records []domain.Record) (int, error) {
	return (Search{p, p.cfg.Verify}).Visible(ctx, records)
}

// Visible has matched every authorized ID. Reject additional documents,
// including a pre-existing tenant index with an overlapping subset.
func (p *Projection) Complete(ctx context.Context, expected int64) error {
	status, raw, err := p.request(ctx, "GET", p.cfg.Search+"/"+p.cfg.Index+"/_count", p.cfg.Verify, nil)
	var result struct {
		Count  int64
		Shards struct{ Failed int } `json:"_shards"`
	}
	if err != nil || status != 200 || json.Unmarshal(raw, &result) != nil || result.Shards.Failed != 0 {
		return unavailable
	}
	if expected < 0 || result.Count != expected {
		return domain.Corrupt
	}
	return nil
}
