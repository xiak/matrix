package nethttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/intakewire"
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

func TestWindowEventKeepsTheSingleSubmissionSchema(t *testing.T) {
	event := domain.Event{ID: "invoice-123", OccurredAt: "2026-12-20T09:45:24Z", Actor: "clerk", Action: "invoice.paid", Target: "bill", Outcome: "success", Correlation: "id-123"}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	ordered, _ := json.Marshal(fields)
	formatted, _ := json.MarshalIndent(fields, "", "  ")
	for _, body := range [][]byte{raw, ordered, formatted, append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), 4096-len(raw))...)} {
		var got domain.Event
		if e := decodeWindowEvent(body, &got); e != nil || got != event {
			t.Fatal("valid event changed", got, e)
		}
	}
	for _, valid := range [][]byte{raw, ordered} {
		for _, suffix := range []string{`,"eventId":"invoice-123"}`, `,"event\u0049d":"invoice-123"}`, `,"tenant":"foreign"}`, `,"ACTION":"invoice.paid"}`, `}{}`, `}` + strings.Repeat(" ", 4097-len(valid))} {
			body := append(bytes.Clone(valid[:len(valid)-1]), suffix...)
			if decodeWindowEvent(body, new(domain.Event)) == nil {
				t.Fatal("ambiguous, unknown or oversized input")
			}
		}
	}
}

func TestWindowBindsOneSourceAndRejectsMalformedEnvelopes(t *testing.T) {
	token := strings.Repeat("af", 32)
	reg := Registration{Credential: token, Audience: "business-audit-ingest", ExpiresAt: time.Now().Add(time.Hour), Intake: usecase.Intake{Store: unreachable{}, Source: domain.Source{Space: "team", ID: "orders", Actions: []string{"approve"}}, Now: time.Now}}
	for _, active := range []bool{false, true} {
		if active {
			reg.Intake.Stream = &usecase.Stream{}
		}
		h, err := New([]Registration{reg}, func(context.Context) error { return nil }, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ready", nil))
		if (w.Header().Get("Accept-Post") == intakewire.MediaType) != active {
			t.Fatal("unsupported advertisement")
		}
		send := func(raw []byte, key, tenant string, want int) []byte {
			r := httptest.NewRequest("POST", "/v1/events", bytes.NewReader(raw))
			r.Header.Set("Content-Type", intakewire.MediaType)
			r.Header.Set("Authorization", "Bearer "+key)
			if tenant != "" {
				r.Header.Set("X-Tenant-ID", tenant)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || strings.Contains(w.Body.String(), token) {
				t.Fatal("invalid window admission", w.Code, want)
			}
			return w.Body.Bytes()
		}
		pack := func(ev ...[]byte) []byte {
			b, e := json.Marshal(intakewire.Window{Events: ev})
			if e != nil {
				t.Fatal(e)
			}
			return b
		}
		a, b := []byte(`{"eventId":"one"}`), []byte(`{"eventId":"two"}`)
		if !active {
			send(pack(a, b), token, "", 400)
			continue
		}
		send(pack(a, b), "other", "", 403)
		send(pack(a, b), token, "foreign", 400)
		send([]byte(`{"events":[],"events":[]}`), token, "", 400)
		send(pack(a, []byte(`{"eventId":"one","eventId":"two"}`)), token, "", 400)
		send(pack(a, []byte(`{"Workspace":"other"}`)), token, "", 400)
		send(pack(a, bytes.Repeat([]byte(" "), 4097)), token, "", 400)
		send(pack(make([][]byte, intakewire.Limit+1)...), token, "", 400)
		send(bytes.Repeat([]byte(" "), intakewire.MaxRequest+1), token, "", 400)
		var reply intakewire.Reply
		if json.Unmarshal(send(pack(a, b), token, "", 200), &reply) != nil || len(reply.Results) != 2 || reply.Results[0].Input != intakewire.Input(a) || reply.Results[1].Input != intakewire.Input(b) || reply.Results[0].Status != 503 || reply.Results[1].Status != 503 {
			t.Fatal("an unready stream gave a misleading receipt")
		}
	}
}
