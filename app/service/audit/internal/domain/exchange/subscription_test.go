package exchange

import (
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	"testing"
)

func TestSubscriptionIsClosedAndFenced(t *testing.T) {
	sub := Subscription{Alias: "a1", State: "UNREGISTERED"}
	step := func(cmd, user string, ok bool) {
		req := auditv1.ExchangeRequest{Command: cmd, RequestID: "r1", Producer: auditv1.SourcePaaS, Revision: sub.Revision}
		if cmd == "preview" {
			req.Destination = Destination
			req.EventType = Ready
			req.SubjectPrefix = "orders-"
		}
		if cmd == "send" || cmd == "reconcile" {
			req.DeliveryID = "pending"
		}
		if err := Validate(req); err != nil && ok {
			t.Fatal(cmd, err)
		}
		next, err := sub.Apply(user, req, 23)
		if (err == nil) != ok {
			t.Fatalf("command %s in %s: %v", cmd, sub.State, err)
		}
		if ok {
			sub = next
		} else if next != sub {
			t.Fatal("rejected transition modified state")
		}
	}
	step("activate", "a", false)
	step("register", "a", true)
	step("verify", "a", true)
	step("preview", "a", true)
	step("approve", "a", false)
	step("activate", "a", false)
	step("approve", "b", true)
	step("preview", "a", false)
	step("activate", "a", true)
	if sub.Position != 23 {
		t.Fatal("activation consumed history")
	}
	e := auditv1.ExchangeEvent{Source: "urn:matrix:source:a1", Subject: "service-installations/orders-1", Type: Ready}
	if !sub.Matches(e) {
		t.Fatal("missing approved match")
	}
	e.Subject = "service-installations/other-1"
	if sub.Matches(e) {
		t.Fatal("unapproved resource")
	}
	step("pause", "a", true)
	step("send", "a", false)
	step("resume", "a", true)
	step("send", "a", true)
	step("revoke", "a", true)
	step("collect", "a", false)
	step("send", "a", false)
	step("reconcile", "a", true)
	step("resume", "a", false)
	r := auditv1.ExchangeRequest{Command: "preview", RequestID: "r", Producer: auditv1.SourcePaaS, Revision: 2, Destination: Destination, EventType: Completed}
	if Validate(r) == nil {
		t.Fatal("cross producer")
	}
	r.EventType = Ready
	r.Destination = "https://example.org"
	if Validate(r) == nil {
		t.Fatal("network target")
	}
	r.Destination = Destination
	r.SubjectPrefix = "*"
	if Validate(r) == nil {
		t.Fatal("unbounded expression")
	}
}
