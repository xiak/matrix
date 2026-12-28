package domain

import (
	"cmp"
	"slices"
	"time"
)

// Impact is a read-only assessment. Only Deploy comes from explicit steps.
// Unknown overlaps the three sets and never confers deployment authority.
type Impact struct {
	Account       string          `json:"account"`
	Project       string          `json:"project"`
	System        string          `json:"system"`
	Environment   string          `json:"environment"`
	Region        string          `json:"region"`
	Revision      int64           `json:"revision"`
	PreviewDigest string          `json:"previewDigest"`
	Deploy        []string        `json:"deploy"`
	Regression    []string        `json:"regression"`
	Observe       []string        `json:"observe"`
	Unknown       []string        `json:"unknown"`
	Targets       []ImpactTarget  `json:"targets"`
	Bindings      []ImpactBinding `json:"bindings"`
	ObservedAt    time.Time       `json:"observedAt"`
	Digest        string          `json:"digest"`
}

type ImpactTarget struct {
	Unit            string    `json:"unit"`
	Application     string    `json:"application"`
	Deployment      string    `json:"deployment"`
	Revision        string    `json:"revision"`
	Generation      uint64    `json:"generation"`
	ResourceVersion uint64    `json:"resourceVersion"`
	Phase           string    `json:"phase"`
	Health          string    `json:"health"`
	ObservedAt      time.Time `json:"observedAt"`
	Digest          string    `json:"digest"`
}

type ImpactBinding struct {
	Unit           string `json:"unit"`
	Input          string `json:"input"`
	Node           string `json:"node"`
	Resource       string `json:"resource"`
	Version        int64  `json:"version"`
	BindingVersion int64  `json:"bindingVersion"`
	identity       string
}

// ImpactScope walks upstream only from the verified regression closure.
// Siblings of an observed dependency never become rollout candidates.
func (d Design) ImpactScope(account string, r Rollout, bindings []Binding) (Impact, error) {
	if account == "" || r.State != "PREVIEW" || r.Project != d.Project || r.System != d.System ||
		r.Environment != d.Environment || r.Revision != d.Revision || r.Base != Digest(d) || !digest.MatchString(r.Digest) {
		return Impact{}, Replan
	}
	out := Impact{Account: account, Project: d.Project, System: d.System, Environment: d.Environment, Region: d.Region,
		Revision: d.Revision, PreviewDigest: r.Digest, Deploy: []string{}, Regression: []string{}, Observe: []string{},
		Unknown: []string{}, Targets: []ImpactTarget{}, Bindings: []ImpactBinding{}}
	selected := map[string]bool{}
	for _, s := range r.Steps {
		selected[s.Unit] = true
		out.Deploy = append(out.Deploy, s.Unit)
	}
	slices.Sort(out.Deploy)
	upstream := map[string][]string{}
	for _, l := range d.Links {
		upstream[l.To] = append(upstream[l.To], l.From)
	}
	included := map[string]bool{}
	queue := slices.Clone(r.Regression)
	for _, k := range queue {
		included[k] = true
		if !selected[k] {
			out.Regression = append(out.Regression, k)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, k := range upstream[queue[i]] {
			if !included[k] {
				included[k] = true
				out.Observe = append(out.Observe, k)
				queue = append(queue, k)
			}
		}
	}
	slices.Sort(out.Observe)
	type slot struct{ unit, input string }
	active := map[slot]Binding{}
	for _, b := range bindings {
		if b.State != "ACTIVE" || !included[b.Unit] {
			continue
		}
		k := slot{b.Unit, b.Input}
		if _, ok := active[k]; ok {
			return Impact{}, Replan
		}
		active[k] = b
	}
	bound := map[string]bool{}
	for _, l := range d.Links {
		if !included[l.To] || l.Kind != "BINDS" || d.Node(l.From).Source == "CUSTOMER" {
			continue
		}
		k := slot{l.To, l.Input}
		b, ok := active[k]
		if !ok || b.Node != l.From || b.Project != d.Project || b.System != d.System || b.Environment != d.Environment ||
			b.Revision <= 0 || b.Revision > d.Revision || b.VersionNumber <= 0 || !ID(b.ID) || !ID(b.Resource) || b.Version <= 0 {
			return Impact{}, Replan
		}
		n := d.Node(b.Node)
		if n.Source == "REUSE" && (n.Resource != b.Resource || n.ExpectedVersion != b.Version) {
			return Impact{}, Replan
		}
		bound[b.Node] = true
		out.Bindings = append(out.Bindings, ImpactBinding{Unit: b.Unit, Input: b.Input, Node: b.Node, Resource: b.Resource,
			Version: b.Version, BindingVersion: b.VersionNumber, identity: b.ID})
		delete(active, k)
	}
	if len(active) > 0 {
		return Impact{}, Replan
	}
	slices.SortFunc(out.Bindings, func(a, b ImpactBinding) int {
		return cmp.Or(cmp.Compare(a.Unit, b.Unit), cmp.Compare(a.Input, b.Input))
	})
	for _, n := range d.Nodes {
		if !included[n.Key] {
			continue
		}
		if h := n.Hosting; h != nil {
			out.Targets = append(out.Targets, ImpactTarget{Unit: n.Key, Application: h.Application, Deployment: h.Deployment, Revision: h.Revision, Generation: h.Generation})
		} else if !bound[n.Key] {
			out.Unknown = append(out.Unknown, n.Key)
		}
	}
	return out, nil
}

func (d Design) VerifyImpact(scope Impact, targets []ImpactTarget, resources map[string]Instance, at time.Time) (Impact, error) {
	if len(scope.Targets) != len(targets) || at.IsZero() {
		return Impact{}, Unavailable
	}
	scope.Targets = slices.Clone(scope.Targets)
	scope.Unknown = slices.Clone(scope.Unknown)
	identities := make([]string, 0, len(scope.Bindings))
	for _, b := range scope.Bindings {
		n := d.Node(b.Node)
		i := resources[b.Resource]
		if i.ID != b.Resource || i.Version != b.Version || !i.Ready || n.Offering != i.Offering || n.Version != i.Engine || i.Region != d.Region {
			return Impact{}, Replan
		}
		identities = append(identities, b.identity)
	}
	// Hash canonical decision fields. Advancing observation timestamps alone
	// must not change the assessment or authorize an action.
	for i, t := range targets {
		want := scope.Targets[i]
		if t.Unit != want.Unit || t.Application != want.Application || t.Deployment != want.Deployment ||
			t.Generation != want.Generation || t.Revision != want.Revision || t.ResourceVersion == 0 ||
			!digest.MatchString(t.Digest) || t.ObservedAt.IsZero() || t.Phase == "" {
			return Impact{}, Replan
		}
		switch t.Health {
		case "UNKNOWN":
			scope.Unknown = append(scope.Unknown, t.Unit)
		case "HEALTHY", "UNHEALTHY":
		default:
			return Impact{}, Unavailable
		}
		scope.Targets[i] = t
		scope.Targets[i].ObservedAt = time.Time{}
	}
	slices.Sort(scope.Unknown)
	scope.Digest = Digest(struct {
		Impact     Impact
		BindingIDs []string
	}{scope, identities})
	scope.Targets = targets
	scope.ObservedAt = at.UTC()
	return scope, nil
}
