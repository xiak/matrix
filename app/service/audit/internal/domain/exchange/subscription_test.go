package exchange

import (
	"strings"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

var trialRoute = auditv1.ExchangeRoute{ID: "regional", Epoch: 2, Digest: strings.Repeat("a", 64), Durable: true}

func TestSubscriptionIsClosedAndFenced(t *testing.T) {
	sub := Subscription{Alias: "a1", State: "UNREGISTERED"}
	step := func(cmd, user string, ok bool) {
		req := auditv1.ExchangeRequest{Command: cmd, RequestID: "r1", Producer: auditv1.SourcePaaS, Revision: sub.Revision}
		if cmd == "preview" {
			req.Destination = Destination
			req.Route = &trialRoute
			req.EventType = "com.xiak.matrix.installation.ready.v1"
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
	e := auditv1.ExchangeEvent{Source: "urn:matrix:source:a1", Subject: "service-installations/orders-1", Type: "com.xiak.matrix.installation.ready.v1"}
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
	r := auditv1.ExchangeRequest{Command: "preview", RequestID: "r", Producer: auditv1.SourcePaaS, Revision: 2, Destination: Destination, Route: &trialRoute, EventType: "com.xiak.matrix.pipeline-run.completed.v1"}
	if Validate(r) == nil {
		t.Fatal("cross producer")
	}
	r.EventType = "com.xiak.matrix.installation.ready.v1"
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

func TestIsolatedSubscriptionsAndRestrictedRebuilds(t *testing.T) {
	r := auditv1.ExchangeRequest{Producer: auditv1.SourceDevOps, Command: "preview", Subscription: "orders-1", RequestID: "plan", Revision: 2, Destination: Destination, Route: &trialRoute, RatePerSecond: 10, EventType: "com.xiak.matrix.pipeline-run.completed.v1"}
	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
	original := Subscription{State: "VERIFIED", Revision: 2}
	approved, err := original.Apply("operator", r, 0)
	if err != nil || approved.Route != trialRoute || approved.Rate != 10 || original.Rate != 0 {
		t.Fatal("preview must pin the transport and budget")
	}
	for _, change := range []func(*auditv1.ExchangeRequest){
		func(v *auditv1.ExchangeRequest) { v.Subscription = "orders.>" },
		func(v *auditv1.ExchangeRequest) { v.Subscription = "X" },
		func(v *auditv1.ExchangeRequest) { v.Route = &auditv1.ExchangeRoute{ID: "http://destination"} },
		func(v *auditv1.ExchangeRequest) { v.RatePerSecond = 101 },
		func(v *auditv1.ExchangeRequest) { v.RatePerSecond = -1 },
		func(v *auditv1.ExchangeRequest) { v.ReplayLimit = 1 },
		func(v *auditv1.ExchangeRequest) { v.Command = "approve" },
		func(v *auditv1.ExchangeRequest) { v.Command = "send"; v.DeliveryID = "item" },
	} {
		other := r
		change(&other)
		if Validate(other) == nil {
			t.Errorf("unexpectedly accepted %+v", other)
		}
	}
	for _, cmd := range []string{"startReplay", "advanceReplay", "cancelReplay"} {
		if (Grant{Operate: true, Approve: true}).Allows(cmd) || !(Grant{Replay: true}).Allows(cmd) {
			t.Fatal("rebuild requires an explicit grant")
		}
	}
	for _, cmd := range []string{"collect", "send", "redrive", "approveRedrive", "reconcile", "activate"} {
		if (Grant{Replay: true}).Allows(cmd) {
			t.Fatal("rebuild grant allowed", cmd)
		}
	}
	for _, limit := range []int{-1, 0, 1, 1000, 1001} {
		v := auditv1.ExchangeRequest{Producer: auditv1.SourceDevOps, Command: "startReplay", Revision: 5, RequestID: "r", ReplayLimit: limit}
		if (Validate(v) == nil) != (limit > 0 && limit <= 1000) {
			t.Fatal(limit)
		}
	}
}
func TestDeadLetterNeedsNegativeEvidenceAndIndependentApproval(t *testing.T) {
	for attempt := 1; attempt < 3; attempt++ {
		state, why, wait := MissingReceipt(attempt, 2*time.Second)
		if state != "PENDING" || why != "RECEIPT_MISSING" || wait != time.Duration(200<<(attempt-1)+100)*time.Millisecond {
			t.Fatal(state, why, wait)
		}
	}
	state, why, wait := MissingReceipt(3, 0)
	if state != "DEAD" || why != "RETRY_EXHAUSTED" || wait != 0 {
		t.Fatal(state, why, wait)
	}
	for _, cmd := range []string{"requestRedrive", "approveRedrive", "redrive"} {
		if Redrive(cmd, "a", "a", "b", "UNKNOWN", true) == nil || Redrive(cmd, "a", "a", "b", "DEAD", false) == nil {
			t.Fatal("unresolved or already committed", cmd)
		}
	}
	if Redrive("approveRedrive", "a", "a", "", "DEAD", true) != ErrForbidden ||
		Redrive("redrive", "b", "a", "b", "DEAD", true) != ErrForbidden ||
		Redrive("redrive", "a", "a", "a", "DEAD", true) == nil ||
		Redrive("redrive", "a", "a", "b", "DEAD", true) != nil {
		t.Fatal("separation of duties")
	}
}

func TestRetiredAndReplacedDeliveryProfiles(t *testing.T) {
	s := Subscription{Route: trialRoute}
	for _, mutate := range []func(*auditv1.ExchangeRoute){
		func(v *auditv1.ExchangeRoute) { v.ID = "other" },
		func(v *auditv1.ExchangeRoute) { v.Epoch++ },
		func(v *auditv1.ExchangeRoute) { v.Digest = strings.Repeat("0", 64) },
		func(v *auditv1.ExchangeRoute) { v.Durable = false },
	} {
		changed := trialRoute
		mutate(&changed)
		for _, cmd := range []string{"preview", "approve", "activate", "resume", "collect", "send", "redrive", "advanceReplay"} {
			r := auditv1.ExchangeRequest{Command: cmd, Route: &trialRoute}
			if s.CheckRoute(r, []auditv1.ExchangeRoute{trialRoute}) != nil || s.CheckRoute(r, []auditv1.ExchangeRoute{changed}) != ErrConflict || s.CheckRoute(r, nil) != ErrConflict {
				t.Fatalf("unfenced %s", cmd)
			}
		}
		for _, cmd := range []string{"pause", "revoke", "reconcile", "cancelReplay"} {
			if s.CheckRoute(auditv1.ExchangeRequest{Command: cmd}, nil) != nil {
				t.Fatal(cmd)
			}
		}
	}
}
