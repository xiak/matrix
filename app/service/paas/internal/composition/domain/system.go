package domain

// CheckRevision separates logical names from physical identities. A promotion
// must resolve a different deployment, credential audience and installation.
func CheckRevision(next Design, current []Design) error {
	expected := int64(1)
	seen := map[string]bool{}
	var total int
	for _, d := range current {
		if d.Environment == next.Environment {
			expected = d.Revision + 1
			continue
		}
		total += len(d.Nodes)
		for _, n := range d.Nodes {
			if n.Hosting != nil {
				seen["deployment:"+n.Hosting.Deployment] = true
			}
			if n.WorkloadKey != "" {
				seen["workload:"+n.WorkloadKey] = true
			}
			if n.Resource != "" {
				seen["resource:"+n.Resource] = true
			}
		}
	}
	if expected != next.Revision || len(current) >= 32 && expected == 1 || total+len(next.Nodes) > 512 {
		return Conflict
	}
	for _, n := range next.Nodes {
		if n.Hosting != nil && seen["deployment:"+n.Hosting.Deployment] || seen["workload:"+n.WorkloadKey] || seen["resource:"+n.Resource] {
			return Conflict
		}
	}
	return nil
}
