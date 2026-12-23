package site

import (
	"strings"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

func TestApprovalBindsCredentialAndRetiresEpoch(t *testing.T) {
	s := Registration{State: "REGISTERED", Revision: 1}
	cmd := func(user, action string, epoch int64, want error) {
		t.Helper()
		next, err := s.Apply(user, Grant{true, true}, auditv1.SiteRequest{Command: action, Revision: s.Revision}, epoch)
		if err != want {
			t.Fatalf("%s: %v", action, err)
		}
		if err == nil {
			s = next
		}
	}
	cmd("a", "request", 1, nil)
	cmd("a", "approve", 1, ErrForbidden)
	cmd("b", "approve", 2, ErrConflict)
	cmd("b", "approve", 1, nil)
	cmd("b", "revoke", 1, nil)
	cmd("a", "request", 1, ErrConflict)
	cmd("a", "request", 2, nil)
	cmd("b", "approve", 2, nil)
	if s.Epoch != 2 || s.State != "ACTIVE" {
		t.Fatal(s)
	}
}

func TestContiguousFileAndTimeBoundary(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	now := time.Now().UTC()
	o := Observation{File: a, End: 100, At: now, RawDigest: Hash([]byte("original")), RequestID: b, Method: "PUT", Status: 201}
	c, err := (Checkpoint{}).Append(a, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Append(a, o); err != ErrGap {
		t.Fatal("duplicate bytes")
	}
	o.File = b
	o.Start = 10
	if _, err = c.Append(a, o); err != ErrGap {
		t.Fatal("rotation missing prefix")
	}
	o.Start = 0
	rotated, err := c.Append(a, o)
	if err != nil || rotated.Sequence != 2 || rotated.Receipt == c.Receipt {
		t.Fatal(rotated)
	}
	other, _ := (Checkpoint{}).Append(b, o)
	first, _ := (Checkpoint{}).Append(a, o)
	if first.Receipt == other.Receipt {
		t.Fatal("not bound to source")
	}
	for _, p := range []Transfer{{Source: a, Sent: now, Items: []Observation{o}}, {Source: a, Sent: now.Add(-time.Minute)}, {Source: a, Sent: now.Add(time.Minute)}, {Source: a, Sent: now, Revision: 1, Coverage: "OBSERVING", Items: make([]Observation, BatchSize+1)}} {
		if p.Validate(now) == nil {
			t.Fatal("unsafe probe or batch")
		}
	}
}
