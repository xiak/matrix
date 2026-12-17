package domain

import "time"

type Capacity struct {
	CPU     uint64 `json:"cpuMillicores"`
	Memory  uint64 `json:"memoryMiB"`
	Storage uint64 `json:"storageGiB"`
}
type Offering struct {
	Version  string    `json:"version"`
	Contract string    `json:"contract"`
	Open     bool      `json:"open"`
	Shape    *Capacity `json:"shape,omitempty"`
}
type Instance struct {
	ID       string `json:"id"`
	Version  int64  `json:"version"`
	Engine   string `json:"engine"`
	Offering string `json:"offering"`
	Region   string `json:"region"`
	Ready    bool   `json:"ready"`
}
type Deployment struct {
	Revision   string     `json:"revision"`
	Generation uint64     `json:"generation"`
	Phase      string     `json:"phase"`
	Health     string     `json:"health"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
}
type Snapshot struct {
	Account     string                `json:"account"`
	Principal   string                `json:"principal"`
	Capacity    *Capacity             `json:"capacity,omitempty"`
	Offerings   map[string]Offering   `json:"offerings"`
	Instances   map[string]Instance   `json:"instances"`
	Deployments map[string]Deployment `json:"deployments"`
}

type Assessment struct {
	Recordable bool `json:"recordable"`
	Plan
	Snapshot   Snapshot  `json:"snapshot"`
	ObservedAt time.Time `json:"observedAt"`
}

func (p Plan) Check(snapshot Snapshot, now time.Time) Assessment {
	p.Mode = "PREFLIGHT"
	p.Blockers = []string{}
	var need Capacity
	for _, n := range p.Design.Nodes {
		block := func(reason string) { p.Blockers = append(p.Blockers, n.Key+":"+reason) }
		switch n.Source {
		case "NEW":
			o, ok := snapshot.Offerings[n.Key]
			switch {
			case !ok:
				block("OFFERING_UNAVAILABLE")
			case !o.Open:
				block("SALES_CLOSED")
			case o.Version != n.Version:
				block("VERSION_CHANGED")
			case o.Shape == nil:
				block("SHAPE_UNAVAILABLE")
			default:
				q := uint64(n.Quantity)
				need.CPU += q * o.Shape.CPU
				need.Memory += q * o.Shape.Memory
				need.Storage += q * o.Shape.Storage
			}
		case "REUSE":
			r, ok := snapshot.Instances[n.Key]
			if !ok || !r.Ready || r.ID != n.Resource || r.Version != n.ExpectedVersion || r.Engine != n.Version || r.Offering != n.Offering || r.Region != p.Design.Region {
				block("REPLAN_REQUIRED")
			}
		case "CUSTOMER":
			if h := n.Hosting; h != nil {
				live, ok := snapshot.Deployments[n.Key]
				if !ok || live.Revision != h.Revision || live.Generation != h.Generation {
					block("DEPLOYMENT_CHANGED")
				}
			}
		}
	}
	if len(p.Purchase) > 0 {
		if c := snapshot.Capacity; c == nil {
			p.Blockers = append(p.Blockers, "CAPACITY_UNKNOWN")
		} else if need.CPU > c.CPU || need.Storage > c.Storage || need.Memory > c.Memory {
			p.Blockers = append(p.Blockers, "CAPACITY_EXCEEDED")
		}
	}
	eligible := len(p.Blockers) == 0
	// Only stable facts enter the approval digest. Health and observation times
	// are checked again at consumption and cannot authorize execution.
	facts := snapshot
	facts.Deployments = nil
	p.Digest = ""
	p.Digest = Digest(struct {
		Plan  Plan
		Facts Snapshot
	}{p, facts})
	p.Blockers = append(p.Blockers, "PRICE_REQUIRED", "GRANT_REQUIRED")
	if len(p.Purchase) > 0 {
		p.Blockers = append(p.Blockers, "QUOTA_CHECK_REQUIRED")
	}
	return Assessment{Recordable: eligible, Plan: p, Snapshot: snapshot, ObservedAt: now.UTC()}
}
