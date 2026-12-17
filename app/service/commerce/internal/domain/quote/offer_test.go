package quote

import (
	"math"
	"testing"
	"time"
)

func sample() Offer {
	price, extra := int64(11), int64(45)
	return Offer{Product: "archive", Seller: "store", Revision: "v1", Region: "r1", Isolation: "solo", Terms: "trial", Approval: "A1", RateVersion: "C1", Currency: "CNY", From: time.Unix(10, 0), Until: time.Unix(10000, 0), DiscountBPS: 1000,
		Dimensions: []Dimension{{"hot", "day", &price}, {"keep", "day", &extra}},
		Profiles: []Profile{
			{"slow", "e1", map[string]Limit{"hot": {1, 3, 1, 2}, "keep": {10, 40, 10, 20}}},
			{"fast", "e2", map[string]Limit{"hot": {2, 10, 2, 4}, "keep": {4, 12, 4, 8}}}},
		Orders: []Order{{"hot", "keep"}}, Estimates: []Estimate{{"weight", []string{"hot", "keep"}, "score"}}}
}
func request() Request {
	return Request{Product: "archive", Revision: "v1", Region: "r1", Isolation: "solo", Currency: "CNY", Mode: "recommend", Needs: Values{"hot": 2, "keep": 3}}
}

var now = time.Unix(20, 0)

func TestRecommendAndSelect(t *testing.T) {
	o, r := sample(), request()
	b := int64(100)
	r.BudgetMinor = &b
	cs, err := o.Evaluate(r, now)
	if err != nil || len(cs) != 2 || cs[0].Profile != "fast" || *cs[0].TotalMinor != 182 || *cs[0].BudgetDeltaMinor != 82 || cs[0].Estimates["weight"] != 8 {
		t.Fatal(cs, err)
	}
	r.Mode, r.Profile = "preset", "slow"
	if cs, err = o.Evaluate(r, now); err != nil || cs[0].Selection["keep"] != 20 {
		t.Fatal(cs, err)
	}
	r.Mode, r.Selection = "custom", Values{"hot": 3, "keep": 10}
	if cs, err = o.Evaluate(r, now); err != nil || *cs[0].TotalMinor != 435 {
		t.Fatal(cs, err)
	}
	r.Selection["keep"] = 11
	if _, err = o.Evaluate(r, now); err != Outside {
		t.Fatal("rounded a custom input")
	}
	r = request()
	r.Needs = Values{"hot": 10, "keep": 40}
	if _, err = o.Evaluate(r, now); err != Outside {
		t.Fatal("combined peaks")
	}
	r.Needs = Values{"hot": 3, "keep": 2}
	if _, err = o.Evaluate(r, now); err != Invalid {
		t.Fatal("impossible order")
	}
	r.Needs = Values{"hot": 2, "other": 1}
	if _, err = o.Evaluate(r, now); err != Invalid {
		t.Fatal("undeclared")
	}
}

func TestApprovedTermsOnly(t *testing.T) {
	o, r := sample(), request()
	o.Dimensions[0].PriceMinor = nil
	c, err := o.Evaluate(r, now)
	if err != nil || c[0].TotalMinor != nil || c[0].Fingerprint != "" || c[0].Blocker != "missing_price" {
		t.Fatal(c, err)
	}
	if _, err = o.Issue(Selection{r, "", "id"}, "a", "b", now); err == nil {
		t.Fatal("unpriced quote")
	}
	p := int64(math.MaxInt64)
	o.Dimensions[0].PriceMinor = &p
	if _, err = o.Evaluate(r, now); err != Overflow {
		t.Fatal("overflow")
	}
	o = sample()
	o.Profiles[0].Evidence = ""
	if _, err = o.Evaluate(r, now); err != Unavailable {
		t.Fatal("evidence")
	}
	o = sample()
	r.Currency = "USD"
	if _, err = o.Evaluate(r, now); err != Unavailable {
		t.Fatal("currency mismatch")
	}
	o.Currency = "USD"
	o.DiscountBPS = 5000
	r.Mode, r.Profile, r.Selection = "custom", "slow", Values{"hot": 3, "keep": 10}
	c, err = o.Evaluate(r, now)
	if err != nil || c[0].Lines[0].DiscountMinor != 17 {
		t.Fatal(c, err)
	}
	q, err := o.Issue(Selection{r, c[0].Fingerprint, "id"}, "a", "b", now)
	if err != nil || q.Verify(o, "a", c[0].Fingerprint, now) != nil || q.Verify(o, "other", c[0].Fingerprint, now) == nil || q.Verify(o, "a", c[0].Fingerprint, o.Until) == nil {
		t.Fatal("scope", err)
	}
	o.RateVersion = "v2"
	if q.Verify(o, "a", c[0].Fingerprint, now) == nil {
		t.Fatal("price drift")
	}
	o.RateVersion = "C1"
	*q.Result.TotalMinor = 0
	if q.Verify(o, "a", c[0].Fingerprint, now) == nil {
		t.Fatal("tampering")
	}
}
