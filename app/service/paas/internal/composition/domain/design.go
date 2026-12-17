// Package domain owns solution intent. It has no authority to buy capacity,
// grant access, resolve credentials or start deployments.
package domain

import (
	"cmp"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var (
	Invalid        = errors.New("invalid solution")
	Unavailable    = errors.New("reference unavailable")
	Conflict       = errors.New("revision or allocation conflict")
	ReplayConflict = errors.New("idempotency conflict")
	Replan         = errors.New("replan required")
	id             = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
	digest         = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func ID(s string) bool { return id.MatchString(s) }
func Digest(v any) string {
	// All callers pass closed structs, integers, slices and strings.
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte("matrix.solution.v1\x00"), b...)))
}

type Design struct {
	Project     string `json:"project"`
	System      string `json:"system"`
	Environment string `json:"environment"`
	Region      string `json:"region"`
	Revision    int64  `json:"revision"`
	Nodes       []Node `json:"nodes"`
	Links       []Link `json:"links"`
}
type Node struct {
	Key             string   `json:"key"`
	Source          string   `json:"source"`
	Version         string   `json:"version"`
	Owner           string   `json:"owner"`
	Purpose         string   `json:"purpose"`
	Offering        string   `json:"offering,omitempty"`
	Shape           string   `json:"shape,omitempty"`
	Quantity        int      `json:"quantity,omitempty"`
	Resource        string   `json:"resource,omitempty"`
	ExpectedVersion int64    `json:"expectedVersion,omitempty"`
	Shared          bool     `json:"shared,omitempty"`
	Contract        string   `json:"contract,omitempty"`
	Artifact        string   `json:"artifact,omitempty"`
	Domain          string   `json:"domain,omitempty"`
	Verify          string   `json:"verify,omitempty"`
	WorkloadKey     string   `json:"workloadKey,omitempty"`
	Hosting         *Hosting `json:"hosting,omitempty"`
}
type Hosting struct {
	Application string `json:"application"`
	Deployment  string `json:"deployment"`
	Revision    string `json:"revision"`
	Generation  uint64 `json:"generation"`
}
type Link struct {
	From      string   `json:"from"`
	To        string   `json:"to"`
	Kind      string   `json:"kind"`
	Version   string   `json:"version"`
	Input     string   `json:"input,omitempty"`
	TimeoutMS int      `json:"timeoutMs,omitempty"`
	Fallback  string   `json:"fallback,omitempty"`
	Accepts   []string `json:"accepts,omitempty"`
}

func PublicKey(encoded string) (*rsa.PublicKey, error) {
	if len(encoded) > 1024 {
		return nil, Invalid
	}
	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(der) != encoded {
		return nil, Invalid
	}
	k, err := x509.ParsePKCS1PublicKey(der)
	if err != nil || k.E != 65537 || k.N.BitLen() < 3072 || k.N.BitLen() > 4096 || k.N.Bit(0) == 0 {
		return nil, Invalid
	}
	return k, nil
}

func (n Node) valid() bool {
	if !ID(n.Key) || !ID(n.Version) || strings.EqualFold(n.Version, "latest") || !ID(n.Owner) || !ID(n.Purpose) {
		return false
	}
	switch n.Source {
	case "NEW", "REUSE":
		if !ID(n.Offering) || n.Contract != "" || n.Artifact != "" || n.Domain != "" || n.Verify != "" || n.WorkloadKey != "" || n.Hosting != nil {
			return false
		}
		if n.Source == "NEW" {
			return ID(n.Shape) && n.Quantity >= 1 && n.Quantity <= 100 && n.Resource == "" && n.ExpectedVersion == 0
		}
		return ID(n.Resource) && n.ExpectedVersion > 0 && n.ExpectedVersion <= 9007199254740991 && n.Quantity == 0 && n.Shape == ""
	case "CUSTOMER":
		if !ID(n.Verify) || n.Resource != "" || n.ExpectedVersion != 0 || n.Shared || n.Offering != "" || n.Shape != "" || n.Quantity != 0 {
			return false
		}
		if n.Contract != "" {
			return ID(n.Contract) && n.Artifact == "" && n.Domain == "" && n.Hosting == nil && n.WorkloadKey == ""
		}
		if !digest.MatchString(n.Artifact) || !ID(n.Domain) {
			return false
		}
		if n.WorkloadKey != "" {
			if _, err := PublicKey(n.WorkloadKey); err != nil {
				return false
			}
		}
		h := n.Hosting
		return h == nil || (ID(h.Application) && ID(h.Deployment) && ID(h.Revision) && h.Generation > 0 && h.Generation <= 9007199254740991)
	}
	return false
}

func (d Design) Normalize() (Design, error) {
	if !ID(d.Project) || !ID(d.System) || !ID(d.Environment) || !ID(d.Region) || d.Revision < 1 || d.Revision > 9007199254740991 || len(d.Nodes) < 1 || len(d.Nodes) > 256 || len(d.Links) > 2048 {
		return Design{}, Invalid
	}
	d.Nodes = slices.Clone(d.Nodes)
	d.Links = slices.Clone(d.Links)
	if d.Links == nil {
		d.Links = []Link{}
	}
	slices.SortFunc(d.Nodes, func(a, b Node) int { return cmp.Compare(a.Key, b.Key) })
	slices.SortFunc(d.Links, func(a, b Link) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Input, b.Input))
	})
	nodes := map[string]Node{}
	resources, deployments, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, n := range d.Nodes {
		if !n.valid() || nodes[n.Key].Key != "" || resources[n.Resource] || keys[n.WorkloadKey] {
			return Design{}, Invalid
		}
		if n.Resource != "" {
			resources[n.Resource] = true
		}
		if n.WorkloadKey != "" {
			keys[n.WorkloadKey] = true
		}
		if n.Hosting != nil {
			if deployments[n.Hosting.Deployment] {
				return Design{}, Invalid
			}
			deployments[n.Hosting.Deployment] = true
		}
		nodes[n.Key] = n
	}
	inputs := map[[2]string]bool{}
	consumers := map[string]int{}
	for i, l := range d.Links {
		if len(l.Accepts) > 0 {
			if len(l.Accepts) > 16 || l.Kind == "BINDS" || l.Kind == "RELEASE" {
				return Design{}, Invalid
			}
			a := slices.Clone(l.Accepts)
			slices.Sort(a)
			for j, v := range a {
				if !ID(v) || strings.EqualFold(v, "latest") || j > 0 && v == a[j-1] {
					return Design{}, Invalid
				}
			}
			d.Links[i].Accepts = a
		}
		src, dst := nodes[l.From], nodes[l.To]
		if src.Key == "" || dst.Key == "" || src.Version != l.Version || l.From == l.To {
			return Design{}, Invalid
		}
		if i > 0 {
			p := d.Links[i-1]
			if p.From == l.From && p.To == l.To && p.Kind == l.Kind && p.Input == l.Input {
				return Design{}, Invalid
			}
		}
		if l.Kind != "CALLS" && (l.TimeoutMS != 0 || l.Fallback != "") {
			return Design{}, Invalid
		}
		if l.Kind != "BINDS" && l.Input != "" {
			return Design{}, Invalid
		}
		switch l.Kind {
		case "REQUIRES", "RELEASE":
		case "CALLS":
			if src.Artifact == "" || dst.Artifact == "" || l.TimeoutMS < 1 || l.TimeoutMS > 60000 || !ID(l.Fallback) {
				return Design{}, Invalid
			}
		case "BINDS":
			slot := [2]string{l.To, l.Input}
			if !ID(l.Input) || inputs[slot] || dst.Artifact == "" || src.Artifact != "" || src.Quantity > 1 {
				return Design{}, Invalid
			}
			inputs[slot] = true
			consumers[l.From]++
			if consumers[l.From] > 1 && !src.Shared && src.Contract == "" {
				return Design{}, Invalid
			}
		default:
			return Design{}, Invalid
		}
	}
	return d, nil
}
func (d Design) Node(key string) Node {
	for _, n := range d.Nodes {
		if n.Key == key {
			return n
		}
	}
	return Node{}
}
