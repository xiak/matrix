package domain

import (
	"errors"
	"testing"
	"time"
)

func TestEnterpriseLifecycleDoesNotReactivateOldAccess(t *testing.T) {
	now := time.Unix(1700000000, 0)
	original := Enterprise{ID: "beta", Name: "同名企业", State: Active, Version: 1}
	invitation := Invitation{Enterprise: "beta", Subject: "li", Version: 1, Expires: now.Add(time.Hour)}
	session := Session{Enterprise: "beta", Subject: "li", Version: 1, Audience: "contract", Expires: now.Add(time.Hour)}
	member := Member{Enterprise: "beta", Subject: "li", Enabled: true}
	if !original.CanAccept(invitation, now) || !original.Permits(member, session, "contract", now) {
		t.Fatal("active")
	}
	other := original
	other.ID = "gamma"
	if other.CanAccept(invitation, now) || other.Permits(member, session, "contract", now) {
		t.Fatal("same name is not the same enterprise")
	}
	suspended, err := original.Transition(Pause, 1, now, time.Hour)
	if err != nil || suspended.Permits(member, session, "contract", now) || suspended.CanAccept(invitation, now) {
		t.Fatal("suspension")
	}
	if _, err = suspended.Transition(Resume, 1, now, time.Hour); !errors.Is(err, Conflict) {
		t.Fatal("stale version")
	}
	resumed, err := suspended.Transition(Resume, 2, now, time.Hour)
	if err != nil || resumed.Permits(member, session, "contract", now) || resumed.CanAccept(invitation, now) {
		t.Fatal("stale access revived")
	}
	if _, err = original.Transition(Exit, 1, now, time.Hour); !errors.Is(err, Conflict) {
		t.Fatal("must suspend first")
	}
	retained, err := suspended.Transition(Exit, 2, now, time.Hour)
	if err != nil || retained.State != Retained {
		t.Fatal("retention")
	}
	if _, err = retained.Transition(Purge, 3, now, time.Hour); !errors.Is(err, Conflict) {
		t.Fatal("early purge")
	}
	if _, err = retained.Transition(Resume, 3, now, time.Hour); !errors.Is(err, Conflict) {
		t.Fatal("resurrected")
	}
	cleared, err := retained.Transition(Purge, 3, now.Add(time.Hour), time.Hour)
	if err != nil || cleared.Name != "" || cleared.State != Purged || cleared.ID != original.ID {
		t.Fatal("tombstone")
	}
}

func TestNoImplicitMembershipOrAudience(t *testing.T) {
	now := time.Unix(1700000000, 0)
	org := Enterprise{ID: "beta", State: Active, Version: 2}
	m := Member{Enterprise: "beta", Subject: "li", Enabled: true}
	s := Session{Enterprise: "beta", Subject: "li", Version: 2, Audience: "contract", Expires: now.Add(time.Hour)}
	if org.Permits(m, s, "other", now) || org.Permits(m, s, "contract", s.Expires) {
		t.Fatal("wrong audience or expired")
	}
	for _, bad := range []Member{{Enterprise: "beta", Subject: "li"}, {Enterprise: "gamma", Subject: "li", Enabled: true}, {Enterprise: "beta", Subject: "other", Enabled: true}} {
		if org.Permits(bad, s, "contract", now) {
			t.Fatal("access with unrelated or revoked membership")
		}
	}
	i := Invitation{Enterprise: "beta", Subject: "li", Version: 2, Expires: now}
	if org.CanAccept(i, now) {
		t.Fatal("expired invitation")
	}
	i.Expires = now.Add(time.Minute)
	i.Consumed = true
	if org.CanAccept(i, now) {
		t.Fatal("replayed invitation")
	}
	org.State = ""
	if org.Permits(m, s, "contract", now) {
		t.Fatal("missing readiness")
	}
}

func TestQuotedCapacity(t *testing.T) {
	p := Plan{"q1", 1, 24}
	if !p.Valid() || (Usage{p, 1}).CheckCapacity() != nil || (Usage{p, 2}).CheckCapacity() != Exhausted || (Usage{Plan{}, 99}).CheckCapacity() != nil {
		t.Fatal("capacity")
	}
	for _, bad := range []Plan{{"q1", 0, 24}, {"q1", 1, -1}, {"", 1, 24}} {
		if bad.Valid() || (Usage{bad, 0}).CheckCapacity() != Invalid {
			t.Fatal("partial contract")
		}
	}
}
