package publication

import (
	"strings"
	"testing"
	"time"
)

func TestReleaseIsolationAndExit(t *testing.T) {
	now := time.Now().UTC()
	p := Contract{Provider: "team", Product: "notify", Version: "1.0.0", Environment: "east", Endpoint: "https://notify.example/v1", Interface: strings.Repeat("f", 64), Input: "event.v1", Output: "receipt.v1", Support: "team", Plan: "trial", Unit: "message", Bundle: 10000, PriceMinor: 5, PerMinute: 200, Until: now.Add(time.Hour)}
	m := Manifest{Contract: p, Application: "router", Artifact: strings.Repeat("b", 64), Evidence: "run1", From: now.Add(-time.Hour), Expires: now.Add(time.Minute)}
	b := Binding{"audit-east", "buyer", "audit", "east", "team", "notify", "east"}
	v := m
	v.Version = "1.1.0"
	v.Evidence = "run2"
	x := m
	x.Version = "2.0.0"
	x.Interface = strings.Repeat("a", 64)
	i := Inventory{map[string]Manifest{m.Key(): m, v.Key(): v, x.Key(): x}, map[string]Binding{b.ID: b}}
	if !i.Valid() {
		t.Fatal("inventory")
	}
	s := Registry{}
	author := Actor{Account: "team", Principal: "a", Author: true, Reviewer: true}
	reviewer := Actor{Account: "team", Principal: "r", Reviewer: true}
	user := Actor{Account: "buyer", Principal: "u", Consume: []string{b.ID}}
	change := func(a Actor, action string, build Manifest, rel string, want error) {
		t.Helper()
		before := s.Revision
		cmd := Change{Revision: before, Action: action, Key: build.Key(), Fingerprint: build.Fingerprint(), Binding: rel}
		if action == "draft" {
			cmd.Spec = &Specification{Name: "通知中心", Quota: build.PerMinute}
		}
		if err := s.Apply(i, a, cmd, now); err != want || (err == nil) != (before+1 == s.Revision) {
			t.Fatalf("%s: %v, want %v", action, err, want)
		}
	}
	for _, build := range []Manifest{m, v, x} {
		change(user, "submit", build, "", Denied)
		tampered := build
		tampered.Artifact = strings.Repeat("1", 64)
		change(author, "submit", tampered, "", Conflict)
		change(author, "draft", build, "", nil)
		change(author, "submit", build, "", nil)
		change(author, "draft", build, "", Conflict)
		change(author, "approve", build, "", Denied)
		change(reviewer, "approve", build, "", nil)
		change(reviewer, "approve", build, "", Conflict)
	}
	if s.Available(i, m.Key(), m.Expires) {
		t.Fatal("expired proof")
	}
	change(user, "subscribe", m, "unbound", Denied)
	change(user, "subscribe", m, b.ID, nil)
	change(author, "close", m, "", nil)
	change(user, "upgrade", x, b.ID, Conflict)
	change(user, "upgrade", v, b.ID, nil)
	change(author, "retire", m, "", Conflict)
	change(user, "finalize", m, b.ID, Conflict)
	if _, err := s.Access(i, m.Key(), b.ID, now); err != Denied {
		t.Fatal("old release still active")
	}
	change(user, "rollback", m, b.ID, nil)
	change(user, "pause", m, b.ID, nil)
	if _, err := s.Access(i, m.Key(), b.ID, now); err != Denied {
		t.Fatal("pause")
	}
	change(user, "resume", m, b.ID, nil)
	if _, err := s.Access(i, m.Key(), b.ID, m.Expires); err != nil {
		t.Fatal("existing consumer lost access")
	}
	changed := b
	changed.Tenant = "elsewhere"
	i.Bindings[b.ID] = changed
	if _, err := s.Access(i, m.Key(), b.ID, now); err != Denied {
		t.Fatal("tenant reassigned")
	}
	i.Bindings[b.ID] = b
	change(user, "cancel", m, b.ID, nil)
	change(user, "subscribe", v, b.ID, Conflict)
	change(author, "retire", m, "", nil)
	if len(s.Subscriptions) != 1 || s.Subscriptions[b.ID].State != "cancelled" {
		t.Fatal("lost exit evidence")
	}
	for _, dep := range []string{m.Key(), "missing"} {
		m.Requires = []string{dep}
		i.Builds[m.Key()] = m
		if i.Valid() {
			t.Fatal("unresolved or cyclic dependency")
		}
	}
	v.Product = "other"
	v.Requires = []string{m.Key()}
	m.Requires = []string{v.Key()}
	i.Builds = map[string]Manifest{m.Key(): m, v.Key(): v}
	if i.Valid() {
		t.Fatal("cycle through another product")
	}
}
