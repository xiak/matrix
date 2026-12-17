package domain

type Target struct {
	Project     string `json:"project"`
	System      string `json:"system"`
	Environment string `json:"environment"`
	Revision    int64  `json:"revision"`
	Unit        string `json:"unit"`
	Input       string `json:"input"`
}
type Acquire struct {
	Target   `json:"target"`
	Resource string `json:"resource"`
	Version  int64  `json:"version"`
}
type Binding struct {
	Acquire
	ID            string `json:"id"`
	Node          string `json:"node"`
	State         string `json:"state"`
	VersionNumber int64  `json:"bindingVersion"`
	Namespace     string `json:"namespace"`
	User          string `json:"user"`
	Sealed        string `json:"sealed,omitempty"`
}
type Release struct {
	Project         string `json:"project"`
	System          string `json:"system"`
	ID              string `json:"id"`
	ExpectedVersion int64  `json:"expectedVersion"`
}
type Claim struct {
	Acquire
	Source   Node
	Consumer Node
	Region   string
}

func (d Design) Claim(a Acquire) (Claim, error) {
	if a.Project != d.Project || a.System != d.System || a.Environment != d.Environment || a.Revision != d.Revision || !ID(a.Resource) || a.Version < 1 {
		return Claim{}, Replan
	}
	for _, l := range d.Links {
		if l.Kind != "BINDS" || l.To != a.Unit || l.Input != a.Input {
			continue
		}
		n, u := d.Node(l.From), d.Node(l.To)
		if n.Source == "CUSTOMER" || u.WorkloadKey == "" {
			return Claim{}, Unavailable
		}
		if n.Source == "REUSE" && (a.Resource != n.Resource || a.Version != n.ExpectedVersion) {
			return Claim{}, Replan
		}
		return Claim{Acquire: a, Source: n, Consumer: u, Region: d.Region}, nil
	}
	return Claim{}, Unavailable
}
func (c Claim) Match(i Instance) bool {
	return i.Ready && i.ID == c.Resource && i.Version == c.Version && i.Offering == c.Source.Offering && i.Engine == c.Source.Version && i.Region == c.Region
}
