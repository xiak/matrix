package nethttp

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

type unreachable struct{}

func (unreachable) Within(context.Context, func(usecase.Transaction) error) error {
	panic("unauthorized database access")
}

func TestSourceOnly(t *testing.T) {
	check := func(context.Context) error { return nil }
	key := strings.Repeat("af", 32)
	subject := Registration{Credential: key, Audience: "business-audit-ingest", ExpiresAt: time.Now().Add(time.Hour), Intake: usecase.Intake{Store: unreachable{}, Source: domain.Source{Space: "beta", ID: "contract", Actions: []string{"contract.approved"}}, Now: time.Now}}
	other := subject
	other.Audience = "business-audit-review"
	if _, err := New([]Registration{other}, check, nil, nil); err != domain.Invalid {
		t.Fatal("wrong audience")
	}
	other = subject
	other.ExpiresAt = time.Now().Add(-time.Second)
	expired, err := New([]Registration{other}, check, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/v1/usage", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	expired.ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatal("expired key", response.Code)
	}
	other = subject
	other.Intake.Source.Space = "gamma"
	if _, err := New([]Registration{subject, other}, check, nil, nil); !errors.Is(err, domain.Invalid) {
		t.Fatal("credential reuse")
	}
	handler, err := New([]Registration{subject}, check, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, header, value, payload string
		want                         int
	}{
		{"/v1/events", "", "", "{}", 403},
		{"/v1/events", "Authorization", "Bearer " + key, "{}", 403},
		{"/v1/events?index=other", "Content-Length", "2", "{}", 400},
		{"/v1/events", "X-Tenant-ID", "gamma", "{}", 400},
		{"/v1/events", "X-Workspace", "other", "{}", 400},
		{"/v1/events", "X-Enterprise", "foreign", "{}", 400},
		{"/v1/events", "Accept", "*/*", `{"actorRef":"a","actorRef":"b"}`, 400},
		{"/v1/events", "Accept", "*/*", `{"index":"a"}`, 400},
		{"/v1/events", "Accept", "*/*", `{"EVENTID":"a"}`, 400},
		{"/v1/events", "Accept", "*/*", strings.Repeat(" ", 4096) + "{}", 400},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.payload))
		r.Header.Set("Content-Type", "application/json")
		if tc.header != "" {
			r.Header.Set("Authorization", "Bearer "+key)
			r.Header.Add(tc.header, tc.value)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), key) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc.path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	reply(w, nil, errors.New("private connection detail"))
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") {
		t.Fatal("diagnostic leak")
	}
}
