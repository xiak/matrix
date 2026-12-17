package domain

import (
	"errors"
	"slices"
)

var Incompatible = errors.New("consumer contract not verified")

type Change struct {
	Unit     string `json:"unit"`
	Revision string `json:"revision"`
	Artifact string `json:"artifact"`
	Version  string `json:"version"`
}
type Proposal struct {
	Project     string   `json:"project"`
	System      string   `json:"system"`
	Environment string   `json:"environment"`
	Revision    int64    `json:"revision"`
	Changes     []Change `json:"changes"`
}
type Delivery struct {
	Version   uint64 `json:"resourceVersion,omitempty"`
	Operation string `json:"operation,omitempty"`
	Result    string `json:"result,omitempty"`
}
type Step struct {
	Change
	Deployment       string   `json:"deployment"`
	PreviousRevision string   `json:"previousRevision"`
	PreviousArtifact string   `json:"previousArtifact"`
	PreviousVersion  string   `json:"previousVersion"`
	Generation       uint64   `json:"generation"`
	Batch            int      `json:"batch"`
	Apply            Delivery `json:"apply"`
	Restore          Delivery `json:"restore"`
}
type Rollout struct {
	Project     string   `json:"project"`
	System      string   `json:"system"`
	Environment string   `json:"environment"`
	Revision    int64    `json:"revision"`
	Base        string   `json:"base"`
	Steps       []Step   `json:"steps"`
	Regression  []string `json:"regression"`
	Digest      string   `json:"digest"`
	ID          string   `json:"id,omitempty"`
	Version     int64    `json:"version,omitempty"`
	State       string   `json:"state"`
}

// Only an explicitly selected, independently hosted unit may change. A
// reverse dependency adds a regression obligation, never release authority.
func (d Design) Preview(p Proposal) (Rollout, error) {
	fail := Rollout{}
	if p.Project != d.Project || p.System != d.System || p.Environment != d.Environment || p.Revision != d.Revision || d.Revision >= 9007199254740991 {
		return fail, Replan
	}
	if len(p.Changes) == 0 || len(p.Changes) > len(d.Nodes) {
		return fail, Invalid
	}
	changes := map[string]Change{}
	affected := map[string]bool{}
	for _, c := range p.Changes {
		n := d.Node(c.Unit)
		if n.Hosting == nil || !ID(c.Version) || !ID(c.Revision) || !digest.MatchString(c.Artifact) || c.Artifact == n.Artifact || n.Hosting.Revision == c.Revision || affected[c.Unit] || n.Hosting.Generation > 9007199254740989 {
			return fail, Invalid
		}
		affected[c.Unit] = true
		changes[c.Unit] = c
	}
	for _, l := range d.Links {
		if c, ok := changes[l.From]; ok && c.Version != l.Version && l.Kind != "RELEASE" && !slices.Contains(l.Accepts, c.Version) {
			return fail, Incompatible
		}
	}
	for more := true; more; {
		more = false
		for _, l := range d.Links {
			if affected[l.From] && !affected[l.To] {
				affected[l.To] = true
				more = true
			}
		}
	}
	batches, err := d.batches("COMBINED")
	if err != nil {
		return fail, err
	}
	r := Rollout{Project: d.Project, System: d.System, Environment: d.Environment, Revision: d.Revision, Base: Digest(d), State: "PREVIEW"}
	batch := 0
	for _, wave := range batches {
		next := batch + 1
		for _, key := range wave {
			if affected[key] {
				r.Regression = append(r.Regression, key)
			}
			if c, ok := changes[key]; ok {
				n := d.Node(key)
				h := n.Hosting
				r.Steps = append(r.Steps, Step{Change: c, Deployment: h.Deployment, PreviousRevision: h.Revision, PreviousArtifact: n.Artifact, PreviousVersion: n.Version, Generation: h.Generation, Batch: next})
				batch = next
			}
		}
	}
	slices.Sort(r.Regression)
	if _, err := r.nextDesign(d, false); err != nil {
		return fail, err
	}
	r.Digest = Digest(r)
	return r, nil
}
func (r Rollout) Terminal() bool {
	return r.State == "SUCCEEDED" || r.State == "RESTORED" || r.State == "CANCELLED"
}
func (r Rollout) Pending() (*Step, *Delivery) {
	if r.State == "RECOVERING" {
		for i := len(r.Steps) - 1; i >= 0; i-- {
			s := &r.Steps[i]
			if s.Apply.Operation != "" && s.Restore.Result != "HEALTHY" {
				return s, &s.Restore
			}
		}
	} else if r.State == "RUNNING" {
		for i := range r.Steps {
			s := &r.Steps[i]
			if s.Apply.Result != "HEALTHY" {
				return s, &s.Apply
			}
		}
	}
	return nil, nil
}
func (r *Rollout) Recover() error {
	if r.State != "FAILED" && r.State != "RUNNING" {
		return Conflict
	}
	if _, pending := r.Pending(); pending != nil && pending.Version != 0 {
		return Conflict
	}
	r.State = "RECOVERING"
	if s, _ := r.Pending(); s == nil {
		r.State = "CANCELLED"
	}
	return nil
}
func (r *Rollout) Observe(delivery *Delivery, result string) {
	delivery.Result = result
	if result != "HEALTHY" {
		if r.State == "RECOVERING" {
			r.State = "RECOVERY_FAILED"
		} else {
			r.State = "FAILED"
		}
	} else if step, _ := r.Pending(); step == nil {
		if r.State == "RUNNING" {
			r.State = "SUCCEEDED"
		} else {
			r.State = "RESTORED"
		}
	}
}

// Publishing a new design never moves credentials or reuses an old generation.
func (r Rollout) FinalDesign(d Design) (Design, error) {
	if r.State != "SUCCEEDED" && r.State != "RESTORED" {
		return Design{}, Conflict
	}
	return r.nextDesign(d, r.State == "RESTORED")
}
func (r Rollout) nextDesign(d Design, recovering bool) (Design, error) {
	if r.Base != Digest(d) {
		return Design{}, Conflict
	}
	d.Nodes = slices.Clone(d.Nodes)
	d.Links = slices.Clone(d.Links)
	d.Revision++
	for _, s := range r.Steps {
		for i := range d.Nodes {
			n := &d.Nodes[i]
			if n.Key != s.Unit {
				continue
			}
			h := *n.Hosting
			if recovering {
				if s.Restore.Result != "HEALTHY" {
					continue
				}
				h.Generation += 2
			} else {
				h.Generation++
				h.Revision = s.Revision
				n.Artifact = s.Artifact
				n.Version = s.Version
				for j, l := range d.Links {
					if l.From == s.Unit {
						d.Links[j].Version = s.Version
					}
				}
			}
			n.Hosting = &h
		}
	}
	return d.Normalize()
}
