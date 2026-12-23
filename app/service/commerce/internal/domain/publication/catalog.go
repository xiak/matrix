// Package publication controls internal reuse independently of marketplace sales.
package publication

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"
)

var (
	Denied   = errors.New("not_authorized")
	Upgraded = errors.New("subscription_upgraded")
	Conflict = errors.New("publication_conflict")
	Invalid  = errors.New("invalid_manifest")
	id       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)
	digest   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	version  = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})$`)
	endpoint = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9_-]+)*$`)
)

// Contract is the complete consumer projection. It never contains the deployment graph.
type Contract struct {
	Title       string    `json:"title,omitempty"`
	Provider    string    `json:"provider"`
	Product     string    `json:"product"`
	Version     string    `json:"version"`
	Environment string    `json:"environment"`
	Endpoint    string    `json:"endpoint"`
	Interface   string    `json:"interfaceDigest"`
	Input       string    `json:"input"`
	Output      string    `json:"output"`
	Support     string    `json:"support"`
	Plan        string    `json:"plan"`
	Unit        string    `json:"unit"`
	PerMinute   int64     `json:"perMinute"`
	Bundle      int64     `json:"bundle"`
	PriceMinor  int64     `json:"priceMinor"`
	Until       time.Time `json:"supportUntil"`
}

func (c Contract) ProductKey() string { return c.Provider + "/" + c.Product + "/" + c.Environment }
func (c Contract) Key() string        { return c.ProductKey() + "/" + c.Version }

// Manifest comes from the deployment authority. It binds the verified
// artifact, private resource grants and commercial terms to one environment.
type Manifest struct {
	Contract    `json:"contract"`
	Application string            `json:"application"`
	Artifact    string            `json:"artifactDigest"`
	Bindings    map[string]string `json:"bindings"`
	Requires    []string          `json:"requires,omitempty"`
	Evidence    string            `json:"evidence"`
	From        time.Time         `json:"from"`
	Expires     time.Time         `json:"expires"`
}

func (m Manifest) Fingerprint() string {
	b, _ := json.Marshal(m)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func identifiers(keys ...string) bool {
	for _, v := range keys {
		if !id.MatchString(v) {
			return false
		}
	}
	return true
}
func (m Manifest) valid() bool {
	if !identifiers(m.Provider, m.Product, m.Environment, m.Application, m.Input, m.Output, m.Support, m.Plan, m.Unit, m.Evidence) || !version.MatchString(m.Version) || !digest.MatchString(m.Interface) || !digest.MatchString(m.Artifact) || !endpoint.MatchString(m.Endpoint) || m.From.IsZero() || !m.From.Before(m.Expires) || m.Until.Before(m.Expires) || m.PerMinute < 1 || m.PerMinute > 1000000 || m.Bundle < 1 || m.PriceMinor < 1 || len(m.Requires) > 32 || len(m.Bindings) > 32 {
		return false
	}
	for k, v := range m.Bindings {
		if !identifiers(k, v) {
			return false
		}
	}
	return true
}

type Binding struct {
	ID          string `json:"id"`
	Account     string `json:"account"`
	Consumer    string `json:"consumer"`
	Tenant      string `json:"tenant"`
	Provider    string `json:"provider"`
	Product     string `json:"product"`
	Environment string `json:"environment"`
}

func (b Binding) permits(m Contract) bool {
	return b.Provider == m.Provider && b.Product == m.Product && b.Environment == m.Environment
}

type Inventory struct {
	Builds   map[string]Manifest `json:"builds"`
	Bindings map[string]Binding  `json:"bindings"`
}

func (i Inventory) Valid() bool {
	if len(i.Builds) == 0 {
		return false
	}
	for k, m := range i.Builds {
		if k != m.Key() || !m.valid() || !i.resolved(k, m.Environment, map[string]bool{}) {
			return false
		}
	}
	for k, b := range i.Bindings {
		if k != b.ID || !identifiers(b.ID, b.Account, b.Consumer, b.Tenant, b.Provider, b.Product, b.Environment) {
			return false
		}
	}
	return true
}

// Reject cycles even when the return edge points at another version.
func (i Inventory) resolved(k, env string, path map[string]bool) bool {
	m, ok := i.Builds[k]
	if !ok || m.Environment != env || path[m.ProductKey()] || len(path) >= 32 {
		return false
	}
	path[m.ProductKey()] = true
	defer delete(path, m.ProductKey())
	seen := map[string]bool{}
	for _, d := range m.Requires {
		v := i.Builds[d].ProductKey()
		if seen[v] || !i.resolved(d, env, path) {
			return false
		}
		seen[v] = true
	}
	return true
}

type Specification struct {
	Name  string `json:"name"`
	Quota int64  `json:"quota"`
}

var publicName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} _-]{0,47}$`)

type Release struct {
	Manifest
	Spec     Specification `json:"spec"`
	Author   string        `json:"author"`
	Reviewer string        `json:"reviewer,omitempty"`
	State    string        `json:"state"`
}

func (v Release) Public() Contract {
	c := v.Contract
	c.Title = v.Spec.Name
	c.PerMinute = v.Spec.Quota
	return c
}

type Subscription struct {
	Binding
	Release  string `json:"release"`
	Previous string `json:"previous,omitempty"`
	State    string `json:"state"`
}
type Registry struct {
	Revision      int64                   `json:"revision"`
	Releases      map[string]Release      `json:"releases"`
	Subscriptions map[string]Subscription `json:"subscriptions"`
}
type Actor struct {
	DrainBeforeCancel bool
	Account           string
	Principal         string
	Author            bool
	Reviewer          bool
	Consume           []string
}
type Change struct {
	Spec        *Specification `json:"spec,omitempty"`
	Revision    int64          `json:"revision"`
	Action      string         `json:"action"`
	Key         string         `json:"key"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	Binding     string         `json:"binding,omitempty"`
}

func (r Registry) Available(i Inventory, key string, now time.Time) bool {
	v := r.Releases[key]
	m, ok := i.Builds[key]
	if !ok || v.State != "published" || m.Fingerprint() != v.Fingerprint() || now.Before(m.From) || !now.Before(m.Expires) {
		return false
	}
	for _, ref := range m.Requires {
		if !r.Available(i, ref, now) {
			return false
		}
	}
	return true
}
func (r Registry) inUse(key string) bool {
	for _, s := range r.Subscriptions {
		if s.State != "cancelled" && (s.Release == key || s.Previous == key) {
			return true
		}
	}
	for _, p := range r.Releases {
		if (p.State == "published" || p.State == "closed") && slices.Contains(p.Requires, key) {
			return true
		}
	}
	return false
}
func (r *Registry) Apply(i Inventory, a Actor, c Change, now time.Time) error {
	if (c.Action == "draft") != (c.Spec != nil) {
		return Invalid
	}
	if r.Revision != c.Revision {
		return Conflict
	}
	if r.Releases == nil {
		r.Releases = map[string]Release{}
	}
	if r.Subscriptions == nil {
		r.Subscriptions = map[string]Subscription{}
	}
	var err error
	if c.Binding == "" {
		err = r.publish(i, a, c, now)
	} else {
		err = r.consume(i, a, c, now)
	}
	if err == nil {
		r.Revision++
	}
	return err
}
func (r Registry) publish(i Inventory, a Actor, c Change, now time.Time) error {
	v, exists := r.Releases[c.Key]
	m, known := i.Builds[c.Key]
	if !a.Author && !a.Reviewer || !known || m.Provider != a.Account {
		return Denied
	}
	if c.Fingerprint != m.Fingerprint() || exists && v.Fingerprint() != c.Fingerprint {
		return Conflict
	}
	switch c.Action {
	case "draft", "submit", "approve":
		if now.Before(m.From) || !now.Before(m.Expires) {
			return Conflict
		}
		for _, dep := range m.Requires {
			if !r.Available(i, dep, now) {
				return Conflict
			}
		}
		if c.Action == "draft" {
			if !a.Author || exists && v.Author != a.Principal {
				return Denied
			}
			if exists && v.State != "draft" {
				return Conflict
			}
			if c.Spec == nil || !publicName.MatchString(c.Spec.Name) || c.Spec.Quota <= 0 || c.Spec.Quota > m.PerMinute {
				return Invalid
			}
			v = Release{Manifest: m, Spec: *c.Spec, Author: a.Principal, State: "draft"}
		} else if c.Action == "submit" {
			if !a.Author {
				return Denied
			}
			if v.State != "draft" || v.Author != a.Principal {
				return Conflict
			}
			v.State = "review"
		} else {
			if !a.Reviewer || v.Author == a.Principal {
				return Denied
			}
			if v.State != "review" {
				return Conflict
			}
			v.Reviewer = a.Principal
			v.State = "published"
		}
	case "reject":
		if !a.Reviewer || v.Author == a.Principal {
			return Denied
		}
		if v.State != "review" {
			return Conflict
		}
		v.State = "draft"
	case "close", "retire":
		if !a.Author {
			return Denied
		}
		if c.Action == "close" && v.State == "published" {
			v.State = "closed"
		} else if c.Action == "retire" && v.State == "closed" && !r.inUse(c.Key) {
			v.State = "retired"
		} else {
			return Conflict
		}
	default:
		return Invalid
	}
	r.Releases[c.Key] = v
	return nil
}
func (r Registry) consume(i Inventory, a Actor, c Change, now time.Time) error {
	b, ok := i.Bindings[c.Binding]
	s, exists := r.Subscriptions[c.Binding]
	if !ok || !slices.Contains(a.Consume, b.ID) || b.Account != a.Account || exists && s.Binding != b {
		return Denied
	}
	if s.State == "draining" {
		return Conflict
	}
	v := r.Releases[c.Key]
	current := r.Releases[s.Release]
	switch c.Action {
	case "subscribe", "upgrade", "rollback":
		if !b.permits(v.Contract) {
			return Denied
		}
		if c.Action == "subscribe" {
			if exists || !r.Available(i, c.Key, now) {
				return Conflict
			}
			s = Subscription{Binding: b, Release: c.Key, State: "active"}
		} else {
			if !exists || s.State != "active" || s.Release == c.Key || v.Interface != current.Interface || v.Input != current.Input || v.Output != current.Output || v.Unit != current.Unit || v.Plan != current.Plan {
				return Conflict
			}
			if c.Action == "rollback" {
				if s.Previous != c.Key || v.State != "published" && v.State != "closed" || !now.Before(v.Until) {
					return Conflict
				}
				s.Previous = ""
			} else {
				if v.Spec.Quota < current.Spec.Quota || !r.Available(i, c.Key, now) {
					return Conflict
				}
				s.Previous = s.Release
			}
			s.Release = c.Key
		}
	case "finalize", "pause", "resume", "cancel":
		if !exists || s.Release != c.Key || s.State == "cancelled" {
			return Conflict
		}
		switch c.Action {
		case "finalize":
			if s.Previous == "" || s.State != "active" {
				return Conflict
			}
			s.Previous = ""
		case "pause":
			if s.State != "active" {
				return Conflict
			}
			s.State = "paused"
		case "resume":
			if s.State != "paused" || !now.Before(v.Until) {
				return Conflict
			}
			s.State = "active"
		case "cancel":
			s.State = "cancelled"
			if a.DrainBeforeCancel {
				s.State = "draining"
			}
		}
	default:
		return Invalid
	}
	r.Subscriptions[b.ID] = s
	return nil
}

// Sales closure and proof expiry stop new admissions only. Cancellation
// never grants the same identity to another subscription.
func (r Registry) Access(i Inventory, key, binding string, now time.Time) (Contract, error) {
	return r.access(i, key, binding, now, false)
}

func (r Registry) DispatchAccess(i Inventory, key, binding string, now time.Time) (Contract, error) {
	return r.access(i, key, binding, now, true)
}
func (r Registry) access(i Inventory, key, binding string, now time.Time, dispatch bool) (Contract, error) {
	s, ok := r.Subscriptions[binding]
	v := r.Releases[key]
	if !ok || (s.State != "active" && !(dispatch && s.State == "draining")) || s.Release != key || i.Bindings[binding] != s.Binding || !s.permits(v.Contract) || !now.Before(v.Until) || (v.State != "published" && v.State != "closed") {
		return Contract{}, Denied
	}
	return v.Public(), nil
}

// Replaced reports a binding's explicit upgrade only to the predecessor
// retained for rollback. It grants neither release permission to deliver.
func (r Registry) Replaced(i Inventory, key, binding string, now time.Time) bool {
	s, ok := r.Subscriptions[binding]
	old := r.Releases[key]
	if !ok || key == "" || s.Previous != key || s.Release == key || !s.permits(old.Contract) || !now.Before(old.Until) || (old.State != "published" && old.State != "closed") {
		return false
	}
	_, err := r.Access(i, s.Release, binding, now)
	return err == nil
}

// CompleteDrain is a release-runtime acknowledgement, never a subscriber
// command. A stale acknowledgement cannot free a different reservation.
func (r *Registry) CompleteDrain(release, binding string, revision int64) (Change, error) {
	s, ok := r.Subscriptions[binding]
	if !ok || s.Release != release || s.State != "draining" || revision != r.Revision {
		return Change{}, Conflict
	}
	s.State = "cancelled"
	r.Subscriptions[binding] = s
	r.Revision++
	return Change{Key: release, Binding: binding, Action: "drained", Revision: revision}, nil
}
