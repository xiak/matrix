package nethttp

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
)

// The invalid transport cases must not reach even a transaction boundary.
type unreachable struct{ usecase.Database }

func TestRejectAmbiguousCommandsAndCredentialSubstitution(t *testing.T) {
	operator := strings.Repeat("o", 40)
	app := strings.Repeat("a", 40)
	s := usecase.Service{DB: unreachable{}, Instance: "co", Audience: "approvals", Retention: time.Hour, Now: time.Now}
	check := func(context.Context) error { return errors.New("sensitive diagnostic") }
	if _, err := New(s, Credentials{Operator: app, Application: app}, check); err == nil {
		t.Fatal("mixed credentials")
	}
	h, err := New(s, Credentials{Operator: operator, Application: app}, check)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, key, body string
		status                  int
	}{
		{"GET", "/ready", "", "", 503},
		{"POST", "/v1/enterprises", app, "{}", 403},
		{"POST", "/v1/enterprises", operator, `{"id":"a","id":"b","name":"test"}`, 400},
		{"POST", "/v1/enterprises", operator, `{"id":"a","name":"test","Instance":"other"}`, 400},
		{"POST", "/v1/enterprises", operator, strings.Repeat("x", 5000), 400},
		{"POST", "/v1/enterprises?token=secret", operator, "{}", 400},
		{"POST", "/v1/login", "", `{"enterprise":"a","subject":"m","password":"long-enough-value","version":1}`, 400},
		{"POST", "/v1/introspect", operator, "{}", 403},
		{"POST", "/v1/subscription/close", app, `{"instance":"co","confirmStop":true}`, 403},
		{"POST", "/v1/subscription/close", operator, `{"instance":"other","confirmStop":true}`, 409},
		{"POST", "/v1/subscription/close", operator, `{"instance":"co"}`, 409},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		if tc.key != "" {
			req.Header.Set("Authorization", "Bearer "+tc.key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s returned %d, want %d", tc.path, w.Code, tc.status)
		}
		for _, secret := range []string{app, operator, "sensitive diagnostic", "long-enough-value"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("secret in failure response")
			}
		}
	}
}
