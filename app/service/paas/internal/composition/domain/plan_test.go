package domain

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

func sample(count int) Design {
	d := Design{Project: "cloud", System: "sales", Environment: "poc", Region: "local-primary", Revision: 3, Nodes: []Node{
		{Key: "db", Source: "NEW", Offering: "mysql-8.4", Shape: "mysql-medium", Version: "8.4", Owner: "team", Quantity: 1, Purpose: "orders"},
		{Key: "events", Source: "NEW", Offering: "rabbitmq-4.1", Shape: "rabbitmq-small", Version: "4.1", Owner: "team", Quantity: 1, Shared: true, Purpose: "events"},
		{Key: "cache", Source: "REUSE", Offering: "redis-8.2", Resource: "cache-poc", ExpectedVersion: 12, Shared: true, Version: "8.2", Owner: "team", Purpose: "cache"},
		{Key: "pay", Source: "CUSTOMER", Version: "v1", Contract: "payment-sandbox", Verify: "sandbox-check", Owner: "buyer", Purpose: "payment"},
	}}
	key := func(i int) string { return fmt.Sprintf("service-%02d", i) }
	for i := 0; i < count; i++ {
		n := Node{Key: key(i), Source: "CUSTOMER", Artifact: Digest(i), Domain: "sales", Version: "r1", Owner: "buyer", Verify: "ready", Purpose: "orders"}
		d.Nodes = append(d.Nodes, n)
		if i < 2 {
			for _, ref := range d.Nodes[:4] {
				if i == 0 || ref.Shared {
					d.Links = append(d.Links, Link{Kind: "BINDS", From: ref.Key, To: n.Key, Version: ref.Version, Input: ref.Key})
				}
			}
		}
		if i > 1 {
			kind := "REQUIRES"
			if i%2 == 1 {
				kind = "RELEASE"
			}
			d.Links = append(d.Links, Link{From: key(i - 2), To: n.Key, Kind: kind, Version: "r1"})
		}
		d.Links = append(d.Links, Link{Kind: "CALLS", From: key(i), To: key(i ^ 1), Version: "r1", TimeoutMS: 500, Fallback: "defer"})
	}
	return d
}
func TestFiftyServices(t *testing.T) {
	d := sample(50)
	p, err := Evaluate(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Batches) != 26 || !slices.Equal(p.Batches[0], []string{"cache", "db", "events", "pay"}) || !slices.Equal(p.Purchase, []string{"db", "events"}) || !slices.Equal(p.Reuse, []string{"cache"}) || len(p.Customer) != 51 || p.Execute || p.Quote {
		t.Fatal("invalid inventory or release authority")
	}
	done := map[string]bool{}
	for _, batch := range p.Batches {
		for _, k := range batch {
			if done[k] {
				t.Fatal(k)
			}
			for _, l := range d.Links {
				if l.To == k && l.Kind != "CALLS" && !done[l.From] {
					t.Fatalf("premature %s before %s", k, l.From)
				}
			}
		}
		for _, k := range batch {
			done[k] = true
		}
	}
	if len(done) != 54 {
		t.Fatal("lost unit")
	}
	t.Logf("50 units + 4 prerequisites, %d links, %d batches, first %v last %v", len(d.Links), len(p.Batches), p.Batches[0], p.Batches[25])
	slices.Reverse(d.Nodes)
	slices.Reverse(d.Links)
	again, _ := Evaluate(d)
	if !reflect.DeepEqual(p, again) {
		t.Fatal("unstable plan")
	}
	d.Nodes[0].Version = "r2"
	if _, err = Evaluate(d); err == nil {
		t.Fatal("contradictory versions")
	}
	d = sample(50)
	d.Nodes[2].ExpectedVersion++
	if changed, _ := Evaluate(d); changed.Digest == p.Digest {
		t.Fatal("uncommitted version")
	}
}
func TestClosedCycle(t *testing.T) {
	for _, test := range []struct {
		link  Link
		graph string
	}{
		{Link{Kind: "REQUIRES", From: "service-00", To: "db", Version: "r1"}, "REQUIRES"},
		{Link{Kind: "RELEASE", From: "service-00", To: "db", Version: "r1"}, "COMBINED"},
		{Link{Kind: "RELEASE", From: "service-03", To: "service-01", Version: "r1"}, "RELEASE"},
	} {
		d := sample(6)
		d.Links = append(d.Links, test.link)
		_, err := Evaluate(d)
		c, ok := err.(Cycle)
		if !ok || c.Graph != test.graph || len(c.Path) != 3 || c.Path[0] != c.Path[2] || slices.Contains(c.Path, "service-05") {
			t.Fatal(err)
		}
	}
}
func TestAmbiguousInputs(t *testing.T) {
	for _, change := range []func(*Design){
		func(d *Design) { d.Nodes = append(d.Nodes, d.Nodes[0]) },
		func(d *Design) { n := d.Nodes[2]; n.Key = "alias"; n.ExpectedVersion++; d.Nodes = append(d.Nodes, n) },
		func(d *Design) { d.Nodes[0].Quantity = 0 },
		func(d *Design) { d.Nodes[2].Shared = false },
		func(d *Design) { d.Nodes[0].Resource = "other" },
		func(d *Design) { d.Links[0].To = "ghost" },
		func(d *Design) { d.Links[1].Input = d.Links[0].Input },
		func(d *Design) { d.Links[0].Kind = "unknown" },
		func(d *Design) { d.Nodes[4].Artifact = "latest" },
		func(d *Design) { d.Links[4].TimeoutMS = 0 },
		func(d *Design) { d.Nodes = make([]Node, 257) },
	} {
		d := sample(2)
		change(&d)
		if _, err := Evaluate(d); err == nil {
			t.Fatal("invalid design accepted")
		}
	}
}

func TestSnapshotLocksFactsNotObservationTime(t *testing.T) {
	p, err := Evaluate(sample(2))
	if err != nil {
		t.Fatal(err)
	}
	one := Capacity{CPU: 250, Memory: 512, Storage: 10}
	s := Snapshot{Account: "a", Principal: "owner", Capacity: &Capacity{CPU: 500, Memory: 1024, Storage: 20},
		Offerings: map[string]Offering{"db": {Version: "8.4", Shape: &one, Open: true, Contract: "c1"}, "events": {Version: "4.1", Shape: &one, Open: true, Contract: "c2"}},
		Instances: map[string]Instance{"cache": {ID: "cache-poc", Engine: "8.2", Region: "local-primary", Ready: true, Offering: "redis-8.2", Version: 12}}}
	now := time.Unix(1, 0)
	first := p.Check(s, now)
	if !first.Recordable || first.Mode != "PREFLIGHT" || first.Digest == p.Digest || first.Digest != p.Check(s, now.Add(time.Hour)).Digest || first.Quote || first.Execute {
		t.Fatal("planning authority or volatile digest")
	}
	s.Account = "b"
	if p.Check(s, now).Digest == first.Digest {
		t.Fatal("reused account commitment")
	}
	s.Account = "a"
	s.Capacity.Storage--
	if p.Check(s, now).Recordable {
		t.Fatal("overbooked aggregate capacity")
	}
	s.Capacity.Storage++
	i := s.Instances["cache"]
	i.Version++
	s.Instances["cache"] = i
	changed := p.Check(s, now)
	if changed.Recordable || !slices.Contains(changed.Blockers, "cache:REPLAN_REQUIRED") || changed.Design.Node("cache").ExpectedVersion != 12 {
		t.Fatal("mutated pinned version")
	}
}

func TestEnvironmentAndAcquisitionIdentity(t *testing.T) {
	d := sample(2)
	d.Revision = 1
	d.Nodes[4].WorkloadKey = "validated-key"
	a := Acquire{Target: Target{Project: d.Project, System: d.System, Environment: d.Environment, Revision: d.Revision, Unit: "service-00", Input: "cache"}, Resource: "cache-poc", Version: 12}
	c, err := d.Claim(a)
	if err != nil {
		t.Fatal(err)
	}
	i := Instance{ID: "cache-poc", Region: "local-primary", Offering: "redis-8.2", Engine: "8.2", Ready: true, Version: 12}
	if !c.Match(i) {
		t.Fatal("ready reference not matched")
	}
	i.Region = "other"
	if c.Match(i) {
		t.Fatal("wrong region")
	}
	a.Version = 13
	if _, err = d.Claim(a); err == nil {
		t.Fatal("implicit upgrade")
	}
	a.Version = 12
	a.Input = "pay"
	if _, err = d.Claim(a); err == nil {
		t.Fatal("external resource acquired")
	}
	prod := d
	prod.Environment = "prod"
	prod.Nodes = slices.Clone(d.Nodes)
	if CheckRevision(prod, []Design{d}) == nil {
		t.Fatal("promoted reuse")
	}
	prod.Nodes[2].Resource = "prod-cache"
	if CheckRevision(prod, []Design{d}) == nil {
		t.Fatal("promoted credential")
	}
	prod.Nodes[4].WorkloadKey = "different"
	if CheckRevision(prod, []Design{d}) != nil {
		t.Fatal("independent environment")
	}
	if CheckRevision(prod, []Design{prod}) == nil {
		t.Fatal("overwrote revision")
	}
}

func TestReleaseApprovalAndRecovery(t *testing.T) {
	d := sample(50)
	for i := 0; i < 3; i++ {
		n := &d.Nodes[4+i]
		n.Hosting = &Hosting{Application: n.Key, Deployment: n.Key, Revision: "old", Generation: 77}
	}
	for i := range d.Links {
		if d.Links[i].Kind == "CALLS" || d.Links[i].Kind == "REQUIRES" {
			d.Links[i].Accepts = []string{"r2"}
		}
	}
	d, err := d.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	change := func(name string) Change {
		return Change{Unit: name, Revision: "new", Version: "r2", Artifact: Digest("new")}
	}
	p := Proposal{Project: d.Project, System: d.System, Environment: d.Environment, Revision: d.Revision, Changes: []Change{change("service-02"), change("service-00")}}
	r, err := d.Preview(p)
	if err != nil || len(r.Steps) != 2 || len(r.Regression) != 50 || r.Steps[0].Unit != "service-00" || r.Steps[1].Batch != 2 {
		t.Fatal(r, err)
	}
	slices.Reverse(p.Changes)
	if same, err := d.Preview(p); err != nil || same.Digest != r.Digest {
		t.Fatal("unstable approval")
	}
	p.Changes[0].Version = "r8"
	if _, err := d.Preview(p); err != Incompatible {
		t.Fatal("unverified consumer")
	}
	p.Changes[0] = p.Changes[1]
	if _, err := d.Preview(p); err != Invalid {
		t.Fatal("duplicate approval")
	}
	r.State = "RUNNING"
	step, delivery := r.Pending()
	delivery.Version = 31
	if r.Recover() != Conflict {
		t.Fatal("recovery while submission uncertain")
	}
	delivery.Operation = "op1"
	r.Observe(delivery, "HEALTHY")
	step, delivery = r.Pending()
	if step.Unit != "service-02" {
		t.Fatal("batch order")
	}
	r.Observe(delivery, "REJECTED")
	if r.State != "FAILED" || r.Recover() != nil {
		t.Fatal("missing recovery")
	}
	step, delivery = r.Pending()
	if step.Unit != "service-00" {
		t.Fatal("restoring an untouched service")
	}
	delivery.Operation = "op2"
	r.Observe(delivery, "HEALTHY")
	restored, err := r.FinalDesign(d)
	if err != nil || restored.Revision != d.Revision+1 || restored.Node("service-00").Hosting.Generation != 79 || restored.Node("service-02").Hosting.Generation != 77 || d.Node("service-00").Hosting.Generation != 77 || restored.Node("service-00").Artifact != d.Node("service-00").Artifact {
		t.Fatal("recovery drift")
	}
}
