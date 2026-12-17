// Package nethttp exposes the hosted console and versioned direct access contract.
package nethttp

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
)

//go:embed portal.html
var portal []byte

//go:embed portal.js
var script []byte

//go:embed portal.css
var style []byte

type Credentials struct {
	Operator    string `json:"operator"`
	Application string `json:"application"`
}

type endpoint func(*http.Request) (any, error)

func New(s usecase.Service, keys Credentials, check func(context.Context) error) (http.Handler, error) {
	if len(keys.Operator) < 32 || len(keys.Application) < 32 || keys.Application == keys.Operator ||
		strings.ContainsAny(keys.Operator+keys.Application, " \r\t\n") ||
		!domain.ValidID(s.Instance) || !domain.ValidID(s.Audience) || s.DB == nil || s.Now == nil || check == nil || s.Retention <= 0 {
		return nil, domain.Invalid
	}
	mux := http.NewServeMux()
	asset := func(path, kind string, b []byte) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind+"; charset=utf-8")
			_, _ = w.Write(b)
		})
	}
	asset("/{$}", "text/html", portal)
	asset("/portal.js", "text/javascript", script)
	asset("/portal.css", "text/css", style)
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if err := check(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	route := func(pattern, key string, call endpoint) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if key != "" && subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(key)) != 1 {
				reply(w, nil, domain.Denied)
				return
			}
			result, err := call(r)
			reply(w, result, err)
		})
	}
	route("POST /v1/subscription/close", keys.Operator, func(r *http.Request) (any, error) {
		var in struct {
			Instance    string `json:"instance"`
			ConfirmStop bool   `json:"confirmStop"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		closed, err := s.Unsubscribe(r.Context(), in.Instance, in.ConfirmStop)
		return map[string]any{"instance": s.Instance, "closedAt": closed}, err
	})
	route("GET /v1/usage", keys.Operator, func(r *http.Request) (any, error) { return s.Usage(r.Context()) })
	const org = "/v1/enterprises/{id}"
	route("POST /v1/enterprises", keys.Operator, func(r *http.Request) (any, error) {
		var in struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		return present(s.Open(r.Context(), in.ID, in.Name))
	})
	route("GET "+org, keys.Operator, func(r *http.Request) (any, error) {
		return present(s.Inspect(r.Context(), r.PathValue("id")))
	})
	route("POST "+org+"/lifecycle", keys.Operator, func(r *http.Request) (any, error) {
		var in struct {
			Action  domain.Action `json:"action"`
			Version int64         `json:"version"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		return present(s.Transition(r.Context(), r.PathValue("id"), in.Action, in.Version))
	})
	route("POST "+org+"/invitations", keys.Operator, func(r *http.Request) (any, error) {
		var in struct {
			Subject string `json:"subject"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		token, err := s.Invite(r.Context(), r.PathValue("id"), in.Subject)
		return map[string]string{"invitation": token}, err
	})
	route("POST "+org+"/revocations", keys.Operator, func(r *http.Request) (any, error) {
		var in struct {
			Subject string `json:"subject"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		return nil, s.Revoke(r.Context(), r.PathValue("id"), in.Subject)
	})
	route("POST /v1/enroll", "", func(r *http.Request) (any, error) {
		var in struct {
			Invitation string `json:"invitation"`
			Password   string `json:"password"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		return nil, s.Accept(r.Context(), in.Invitation, in.Password)
	})
	route("POST /v1/login", "", func(r *http.Request) (any, error) {
		var in struct {
			Enterprise string `json:"enterprise"`
			Subject    string `json:"subject"`
			Password   string `json:"password"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		token, err := s.Login(r.Context(), in.Enterprise, in.Subject, in.Password)
		return map[string]string{"token": token}, err
	})
	resolve := func(r *http.Request, token string) (any, error) {
		v, err := s.Resolve(r.Context(), token)
		if err != nil {
			return nil, err
		}
		return map[string]any{"instance": s.Instance, "enterprise": v.Enterprise, "subject": v.Subject,
			"audience": v.Audience, "version": v.Version, "expiresAt": v.Expires.UTC()}, nil
	}
	route("GET /v1/session", "", func(r *http.Request) (any, error) { return resolve(r, bearer(r)) })
	route("POST /v1/introspect", keys.Application, func(r *http.Request) (any, error) {
		var in struct {
			Token string `json:"token"`
		}
		if !decode(r, &in) {
			return nil, domain.Invalid
		}
		return resolve(r, in.Token)
	})
	route("DELETE /v1/session", "", func(r *http.Request) (any, error) { return nil, s.Logout(r.Context(), bearer(r)) })
	guard := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) > 1 ||
			len(r.Header.Values("X-Tenant-Id")) > 0 || len(r.Header.Values("X-Enterprise-Id")) > 0 {
			reply(w, nil, domain.Invalid)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		guard.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}

func present(e domain.Enterprise, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	v := map[string]any{"id": e.ID, "name": e.Name, "state": e.State, "version": e.Version}
	if !e.RetainUntil.IsZero() {
		v["retainUntil"] = e.RetainUntil
	}
	return v, nil
}

func decode(r *http.Request, target any) bool {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && kind == "application/json" && contractjson.DecodeObject(r.Body, 4096, target) == nil
}

func bearer(r *http.Request) string {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return value
}

func reply(w http.ResponseWriter, result any, err error) {
	status := http.StatusOK
	if err != nil {
		code := "unavailable"
		status = http.StatusServiceUnavailable
		switch {
		case errors.Is(err, domain.Invalid):
			code = "invalid"
			status = http.StatusBadRequest
		case errors.Is(err, domain.Denied):
			code = "denied"
			status = http.StatusForbidden
		case errors.Is(err, domain.Exhausted):
			code = "enterprise_quota"
			status = http.StatusTooManyRequests
		case errors.Is(err, domain.Conflict):
			code = "conflict"
			status = http.StatusConflict
		}
		result = map[string]string{"error": code}
	}
	if result == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
}
