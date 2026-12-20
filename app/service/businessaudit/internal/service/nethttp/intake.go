// Package nethttp serves the audit product, independent of platform audit.
package nethttp

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/intakewire"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

//go:embed review.html
var portal []byte

//go:embed review.css
var style []byte

//go:embed review.js
var script []byte

type Registration struct {
	Credential string
	Audience   string
	ExpiresAt  time.Time
	Intake     usecase.Intake
}

func New(registrations []Registration, check func(context.Context) error, reviewers map[string]usecase.Reviewer, exporters map[string]usecase.Exporter) (http.Handler, error) {
	if len(registrations) == 0 || check == nil {
		return nil, domain.Invalid
	}
	streamed := true
	sources := map[[32]byte]Registration{}
	seen := map[[2]string]bool{}
	for _, reg := range registrations {
		key, err := hex.DecodeString(reg.Credential)
		id := sha256.Sum256([]byte(reg.Credential))
		_, duplicate := sources[id]
		s := reg.Intake.Source
		ref := [2]string{s.Space, s.ID}
		if reg.Audience != "business-audit-ingest" || reg.ExpiresAt.IsZero() || err != nil || len(key) != 32 || duplicate || seen[ref] || !domain.ValidID(s.ID) || !domain.ValidID(s.Space) || len(s.Actions) == 0 || reg.Intake.Store == nil || reg.Intake.Now == nil {
			return nil, domain.Invalid
		}
		for _, action := range s.Actions {
			if !domain.ValidID(action) {
				return nil, domain.Invalid
			}
		}
		streamed = streamed && reg.Intake.Stream != nil
		sources[id] = reg
		seen[ref] = true
	}
	mux := http.NewServeMux()
	if len(reviewers) > 0 {
		asset := func(path, kind string, body []byte) {
			mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", kind+"; charset=utf-8")
				_, _ = w.Write(body)
			})
		}
		asset("/{$}", "text/html", portal)
		asset("/review.js", "text/javascript", script)
		asset("/review.css", "text/css", style)
	}
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if err := check(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if streamed {
			w.Header().Set("Accept-Post", intakewire.MediaType)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	route := func(pattern string, call func(usecase.Intake, *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			reg, found := sources[sha256.Sum256([]byte(key))]
			i := reg.Intake
			if !ok || !found || !time.Now().Before(reg.ExpiresAt) || len(r.Header.Values("Authorization")) != 1 {
				reply(w, nil, domain.Denied)
				return
			}
			if r.URL.RawQuery != "" || r.Header.Get("X-Workspace") != "" || r.Header.Get("X-Tenant-ID") != "" || r.Header.Get("X-Enterprise") != "" {
				reply(w, nil, domain.Invalid)
				return
			}
			value, err := call(i, r)
			if errors.Is(err, domain.Conflict) {
				slog.Warn("audit event identity conflict", "workspace", i.Source.Space, "source", i.Source.ID)
			}
			reply(w, value, err)
		})
	}
	route("POST /v1/events", func(i usecase.Intake, r *http.Request) (any, error) {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err == nil && media == intakewire.MediaType && streamed {
			return receiveWindow(i, r)
		}
		var e domain.Event
		if err != nil || media != "application/json" || contractjson.DecodeObject(r.Body, 4096, &e) != nil {
			return nil, domain.Invalid
		}
		return i.Receive(r.Context(), e)
	})
	route("GET /v1/receipts/{event}", func(i usecase.Intake, r *http.Request) (any, error) {
		return i.Lookup(r.Context(), r.PathValue("event"))
	})
	route("GET /v1/usage", func(i usecase.Intake, r *http.Request) (any, error) { return i.Usage(r.Context()) })
	type operation func(usecase.Reviewer, usecase.Exporter, string, *http.Request) (any, error)
	member := func(pattern string, export bool, op operation) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			space := r.PathValue("space")
			reviewer, ok := reviewers[space]
			exporter, enabled := exporters[space]
			token, auth := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			_, writer := sources[sha256.Sum256([]byte(token))]
			if !ok || !auth || writer || len(r.Header.Values("Authorization")) != 1 || (export && !enabled) {
				reply(w, nil, domain.Denied)
				return
			}
			if r.URL.RawQuery != "" || r.Method == "HEAD" {
				reply(w, nil, domain.Invalid)
				return
			}
			if r.Method == "POST" {
				media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil || media != "application/json" {
					reply(w, nil, domain.Invalid)
					return
				}
			}
			v, err := op(reviewer, exporter, token, r)
			reply(w, v, err)
		})
	}
	member("POST /v1/workspaces/{space}/search", false, func(reviewer usecase.Reviewer, _ usecase.Exporter, token string, r *http.Request) (any, error) {
		var q usecase.Query
		if contractjson.DecodeObject(r.Body, 4096, &q) != nil {
			return nil, domain.Invalid
		}
		return reviewer.Search(r.Context(), token, q)
	})
	const exports = "/v1/workspaces/{space}/exports"
	member("POST "+exports, true, func(_ usecase.Reviewer, e usecase.Exporter, token string, r *http.Request) (any, error) {
		var f domain.Filter
		if contractjson.DecodeObject(r.Body, 4096, &f) != nil {
			return nil, domain.Invalid
		}
		return e.Request(r.Context(), token, f)
	})
	member("GET "+exports+"/{id}", true, func(_ usecase.Reviewer, e usecase.Exporter, token string, r *http.Request) (any, error) {
		return e.Preview(r.Context(), token, r.PathValue("id"))
	})
	member("POST "+exports+"/{id}/approve", true, func(_ usecase.Reviewer, e usecase.Exporter, token string, r *http.Request) (any, error) {
		var input struct {
			Confirm bool `json:"confirm"`
		}
		if contractjson.DecodeObject(r.Body, 1024, &input) != nil || !input.Confirm {
			return nil, domain.Invalid
		}
		return map[string]bool{"approved": true}, e.Approve(r.Context(), token, r.PathValue("id"))
	})
	member("POST "+exports+"/{id}/download", true, func(_ usecase.Reviewer, e usecase.Exporter, token string, r *http.Request) (any, error) {
		var input struct{}
		if contractjson.DecodeObject(r.Body, 1024, &input) != nil {
			return nil, domain.Invalid
		}
		return e.Download(r.Context(), token, r.PathValue("id"))
	})
	guard := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		guard.ServeHTTP(w, r)
	}), nil
}

// A complete typed event or a lexicographically ordered object is
// common in machine-produced windows. Exact byte equality with a fresh
// encoding proves the field set, spelling and absence of duplicate keys.
// Other valid encodings retain the normal closed-schema checks.
func decodeWindowEvent(raw []byte, out *domain.Event) error {
	if len(raw) > 4096 {
		return domain.Invalid
	}
	typed := bytes.HasPrefix(raw, []byte(`{"eventId":`))
	ordered := bytes.HasPrefix(raw, []byte(`{"action":`))
	var event domain.Event
	if (typed || ordered) && json.Unmarshal(raw, &event) == nil {
		var exact []byte
		if typed {
			exact, _ = json.Marshal(event)
		} else {
			exact, _ = json.Marshal(map[string]string{
				"eventId": event.ID, "occurredAt": event.OccurredAt, "actorRef": event.Actor,
				"action": event.Action, "targetRef": event.Target, "outcome": event.Outcome,
				"correlationId": event.Correlation,
			})
		}
		if bytes.Equal(exact, raw) {
			*out = event
			return nil
		}
	}
	return contractjson.DecodeObjectBytes(raw, 4096, out)
}

func receiveWindow(i usecase.Intake, r *http.Request) (any, error) {
	var window intakewire.Window
	if contractjson.DecodeObject(r.Body, intakewire.MaxRequest, &window) != nil || len(window.Events) == 0 || len(window.Events) > intakewire.Limit {
		return nil, domain.Invalid
	}
	events := make([]domain.Event, len(window.Events))
	for k, raw := range window.Events {
		if decodeWindowEvent(raw, &events[k]) != nil {
			return nil, domain.Invalid
		}
	}
	decisions := i.Stream.ReceiveWindow(r.Context(), events)
	out := intakewire.Reply{Results: make([]intakewire.Result, len(events))}
	for k, a := range decisions {
		if errors.Is(a.Err, domain.Conflict) {
			slog.Warn("audit event identity conflict", "workspace", i.Source.Space, "source", i.Source.ID)
		}
		status, value, _ := response(a.Receipt, a.Err)
		body, e := json.Marshal(value)
		if e != nil {
			return nil, e
		}
		out.Results[k] = intakewire.Result{Input: intakewire.Input(window.Events[k]), Status: status, Body: append(body, '\n')}
	}
	return out, nil
}

func response(value any, err error) (int, any, string) {
	var retry string
	status := http.StatusOK
	if err != nil {
		var limit *usecase.DailyLimit
		var peak *usecase.PeakLimit
		code := "unavailable"
		status = http.StatusServiceUnavailable
		switch {
		case errors.Is(err, domain.Invalid):
			code, status = "invalid", http.StatusBadRequest
		case errors.Is(err, domain.Denied):
			code, status = "denied", http.StatusForbidden
		case errors.Is(err, domain.Conflict):
			code, status = "conflict", http.StatusConflict
		case errors.As(err, &peak):
			code, status = "peak_limit", http.StatusTooManyRequests
			retry = peak.RetryAt.UTC().Format(http.TimeFormat)
		case errors.As(err, &limit):
			code, status = "daily_limit", http.StatusTooManyRequests
			retry = limit.RetryAt.UTC().Format(http.TimeFormat)
		case errors.Is(err, domain.Corrupt):
			code, status = "integrity_failure", http.StatusConflict
		case errors.Is(err, usecase.QueryBusy):
			code, status = "query_capacity", http.StatusTooManyRequests
			retry = "1"
		case errors.Is(err, usecase.Pending):
			code = "index_pending"
		case errors.Is(err, domain.Backlog):
			code = "delivery_capacity"
			retry = "60"
		}
		value = map[string]string{"error": code}
	}
	return status, value, retry
}

func reply(w http.ResponseWriter, value any, err error) {
	status, value, retry := response(value, err)
	if retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
