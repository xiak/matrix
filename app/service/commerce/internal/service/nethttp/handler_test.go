package nethttp

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

func TestDoNotTrustClaimsInHeadersOrBody(t *testing.T) {
	now := time.Now()
	account := "customer"
	until := now.Add(time.Minute)
	p := usecase.Policy{Grants: []usecase.Grant{{Account: account, Principal: "allowed", Products: []string{"test"}, Until: until}}}
	h := New(usecase.Service{Policy: p, Now: func() time.Time { return now }}, func(_ context.Context, key string) (string, string, error) { return account, key, nil }, func(context.Context) error { return nil })
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"costs", "", 403},
		{"costs?center=other", "", 403},
		{"quotes", `{"buyer":"other"}`, 400},
		{"quotes", `{"request":{"product":"test","product":"second"}}`, 400},
		{"quotes", `{"request":{"Product":"test"}}`, 400},
		{"quotes", `{"request":{"discountBps":1}}`, 400},
		{"evaluations", `{"product":"other"}`, 403},
		{"evaluations", `{"product":"test","needs":{"slots":null}}`, 400},
		{"measurements", `{"meter":"pg","quantity":10}`, 403},
		{"studies/invisible/margin", "", 403},
		{"studies/invisible/observations", `{}`, 403},
		{"studies/invisible/observations", `{"monthlyMinor":100}`, 400},
	} {
		method := "POST"
		if tc.body == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/v1/"+tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer allowed")
		r.Header.Set("X-Account", "other")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Error(tc.path, w.Code)
		}
	}
	for i := range 3 {
		r := httptest.NewRequest("GET", "/v1/offers", nil)
		r.Header.Set("Authorization", "Bearer allowed")
		switch i {
		case 0:
			r.Header.Add("Authorization", "Bearer other")
		case 1:
			account = "swapped"
		case 2:
			account = "customer"
			now = until
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("unverified authorization", i)
		}
	}
}

func TestRejectMissingQuantity(t *testing.T) {
	for _, raw := range []string{`{}`, `{"quantity":null}`, `{"quantity":0}`} {
		r := httptest.NewRequest("POST", "/v1/measurements", strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		f := cost.Fact{Quantity: -1}
		if !decode(r, &f) || (f.Quantity == 0) != (raw == `{"quantity":0}`) {
			t.Fatal("missing quantity")
		}
	}
}
