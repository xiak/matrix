// Package nethttp serves the audit product, independent of platform audit.
package nethttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

type Registration struct {
	Credential string
	Intake     usecase.Intake
}

func New(registrations []Registration, check func(context.Context) error, reviewers map[string]usecase.Reviewer) (http.Handler, error) {
	if len(registrations) == 0 || check == nil {
		return nil, domain.Invalid
	}
	sources := map[[32]byte]usecase.Intake{}
	seen := map[[2]string]bool{}
	for _, reg := range registrations {
		key, err := hex.DecodeString(reg.Credential)
		id := sha256.Sum256([]byte(reg.Credential))
		_, duplicate := sources[id]
		s := reg.Intake.Source
		ref := [2]string{s.Space, s.ID}
		if err != nil || len(key) != 32 || duplicate || seen[ref] || !domain.ValidID(s.ID) || !domain.ValidID(s.Space) || len(s.Actions) == 0 || reg.Intake.Store == nil || reg.Intake.Now == nil {
			return nil, domain.Invalid
		}
		for _, action := range s.Actions {
			if !domain.ValidID(action) {
				return nil, domain.Invalid
			}
		}
		sources[id] = reg.Intake
		seen[ref] = true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if err := check(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	route := func(pattern string, call func(usecase.Intake, *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			i, found := sources[sha256.Sum256([]byte(key))]
			if !ok || !found || len(r.Header.Values("Authorization")) != 1 {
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
	mux.HandleFunc("POST /v1/workspaces/{space}/search", func(w http.ResponseWriter, r *http.Request) {
		reviewer, ok := reviewers[r.PathValue("space")]
		token, auth := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		_, writer := sources[sha256.Sum256([]byte(token))]
		if !ok || !auth || writer || len(r.Header.Values("Authorization")) != 1 {
			reply(w, nil, domain.Denied)
			return
		}
		var q usecase.Query
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || r.URL.RawQuery != "" || contractjson.DecodeObject(r.Body, 4096, &q) != nil {
			reply(w, nil, domain.Invalid)
			return
		}
		value, err := reviewer.Search(r.Context(), token, q)
		reply(w, value, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	}), nil
}

func reply(w http.ResponseWriter, value any, err error) {
	status := http.StatusOK
	if err != nil {
		var limit *usecase.DailyLimit
		code := "unavailable"
		status = http.StatusServiceUnavailable
		switch {
		case errors.Is(err, domain.Invalid):
			code, status = "invalid", http.StatusBadRequest
		case errors.Is(err, domain.Denied):
			code, status = "denied", http.StatusForbidden
		case errors.Is(err, domain.Conflict):
			code, status = "conflict", http.StatusConflict
		case errors.As(err, &limit):
			code, status = "daily_limit", http.StatusTooManyRequests
			w.Header().Set("Retry-After", limit.RetryAt.UTC().Format(http.TimeFormat))
		case errors.Is(err, domain.Corrupt):
			code, status = "integrity_failure", http.StatusConflict
		case errors.Is(err, usecase.Pending):
			code = "index_pending"
		case errors.Is(err, domain.Backlog):
			code = "delivery_capacity"
			w.Header().Set("Retry-After", "60")
		}
		value = map[string]string{"error": code}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
