package domain

import "slices"

type Plan struct {
	Mode     string     `json:"mode"`
	Design   Design     `json:"design"`
	Purchase []string   `json:"purchase"`
	Reuse    []string   `json:"reuse"`
	Customer []string   `json:"customer"`
	Batches  [][]string `json:"batches"`
	Blockers []string   `json:"blockers"`
	Quote    bool       `json:"quotable"`
	Execute  bool       `json:"executable"`
	Digest   string     `json:"digest"`
}
type Cycle struct {
	Graph string   `json:"graph"`
	Path  []string `json:"path"`
}

func (c Cycle) Error() string { return "dependency cycle" }

func Evaluate(input Design) (Plan, error) {
	d, err := input.Normalize()
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Design: d, Mode: "SIMULATION", Purchase: []string{}, Reuse: []string{}, Customer: []string{}, Blockers: []string{"PRICE_REQUIRED", "GRANT_REQUIRED"}}
	for _, n := range d.Nodes {
		switch n.Source {
		case "NEW":
			p.Purchase = append(p.Purchase, n.Key)
		case "REUSE":
			p.Reuse = append(p.Reuse, n.Key)
		case "CUSTOMER":
			p.Customer = append(p.Customer, n.Key)
		}
	}
	for _, kind := range []string{"REQUIRES", "RELEASE", "COMBINED"} {
		p.Batches, err = d.batches(kind)
		if err != nil {
			return Plan{}, err
		}
	}
	p.Digest = Digest(p)
	return p, nil
}
func (d Design) batches(kind string) ([][]string, error) {
	next := map[string][]string{}
	pending := map[string]int{}
	for _, n := range d.Nodes {
		pending[n.Key] = 0
	}
	for _, l := range d.Links {
		k := l.Kind
		if k == "BINDS" {
			k = "REQUIRES"
		}
		if k == "CALLS" || kind != "COMBINED" && kind != k {
			continue
		}
		next[l.From] = append(next[l.From], l.To)
		pending[l.To]++
	}
	var result [][]string
	for len(pending) > 0 {
		batch := []string{}
		for _, n := range d.Nodes {
			if count, ok := pending[n.Key]; ok && count == 0 {
				batch = append(batch, n.Key)
			}
		}
		if len(batch) == 0 {
			return nil, Cycle{Graph: kind, Path: cycle(d.Nodes, next, pending)}
		}
		result = append(result, batch)
		for _, key := range batch {
			delete(pending, key)
			for _, to := range next[key] {
				pending[to]--
			}
		}
	}
	return result, nil
}

// Return a closed path, never the downstream nodes blocked by that path.
func cycle(nodes []Node, next map[string][]string, pending map[string]int) []string {
	seen := map[string]bool{}
	var visit func(string, []string) []string
	visit = func(n string, stack []string) []string {
		if i := slices.Index(stack, n); i >= 0 {
			return append(stack[i:], n)
		}
		if seen[n] {
			return nil
		}
		seen[n] = true
		for _, v := range next[n] {
			if path := visit(v, append(stack, n)); path != nil {
				return path
			}
		}
		return nil
	}
	for _, n := range nodes {
		if pending[n.Key] > 0 {
			if path := visit(n.Key, nil); path != nil {
				return path
			}
		}
	}
	return nil
}
