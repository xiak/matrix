package nethttp

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/paas/internal/composition/data/authority"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
	"github.com/xiak/matrix/app/service/paas/internal/composition/usecase"
)

const Prefix = "/managed-services/v1/application-center/"

func Handler(sources *authority.Sources, store usecase.Store) http.Handler {
	routes := http.NewServeMux()
	type operation func(usecase.Center, *http.Request, string) (any, error)
	register := func(path string, write bool, run operation) {
		routes.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			ctx := r.Context()
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) != 1 {
				reply(w, nil, domain.Invalid)
				return
			}
			source, scope, err := sources.Resolve(ctx, r.Header.Get("Authorization"), r.RemoteAddr)
			if err != nil {
				reply(w, nil, err)
				return
			}
			key := r.Header.Get("Idempotency-Key")
			if write && (len(r.Header.Values("Idempotency-Key")) != 1 || !domain.ID(key)) {
				reply(w, nil, domain.Invalid)
				return
			}
			if r.Method == http.MethodPost {
				content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil || content != "application/json" {
					reply(w, nil, domain.Invalid)
					return
				}
			} else if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
				reply(w, nil, domain.Invalid)
				return
			}
			result, err := run(usecase.Center{Scope: scope, Authority: source, Store: store}, r, key)
			reply(w, result, err)
		})
	}
	register("POST "+Prefix+"rollouts/preview", false, func(c usecase.Center, r *http.Request, _ string) (any, error) {
		var p domain.Proposal
		if contractjson.DecodeObject(r.Body, 1<<20, &p) != nil {
			return nil, domain.Invalid
		}
		return c.Preview(r.Context(), p)
	})
	register("POST "+Prefix+"rollouts/impact", false, func(c usecase.Center, r *http.Request, _ string) (any, error) {
		var a usecase.Approval
		if len(r.Header.Values("Idempotency-Key")) > 0 || contractjson.DecodeObject(r.Body, 1<<20, &a) != nil {
			return nil, domain.Invalid
		}
		return c.InspectImpact(r.Context(), a)
	})
	register("POST "+Prefix+"rollouts", true, func(c usecase.Center, r *http.Request, key string) (any, error) {
		var a usecase.Approval
		if contractjson.DecodeObject(r.Body, 1<<20, &a) != nil {
			return nil, domain.Invalid
		}
		return c.Approve(r.Context(), key, a)
	})
	register("POST "+Prefix+"rollouts/advance", true, func(c usecase.Center, r *http.Request, key string) (any, error) {
		var a usecase.Advance
		if contractjson.DecodeObject(r.Body, 8192, &a) != nil {
			return nil, domain.Invalid
		}
		return c.Advance(r.Context(), key, a)
	})
	register("POST "+Prefix+"preflight", false, func(c usecase.Center, r *http.Request, _ string) (any, error) {
		var d domain.Design
		if contractjson.DecodeObject(r.Body, 1<<20, &d) != nil {
			return nil, domain.Invalid
		}
		return c.Preflight(r.Context(), d)
	})
	register("POST "+Prefix+"revisions", true, func(c usecase.Center, r *http.Request, key string) (any, error) {
		var v usecase.Revision
		if contractjson.DecodeObject(r.Body, 1<<20, &v) != nil {
			return nil, domain.Invalid
		}
		return c.Revise(r.Context(), key, v)
	})
	register("GET "+Prefix+"systems/{project}/{system}", false, func(c usecase.Center, r *http.Request, _ string) (any, error) {
		return c.Get(r.Context(), r.PathValue("project"), r.PathValue("system"))
	})
	register("POST "+Prefix+"bindings", true, func(c usecase.Center, r *http.Request, key string) (any, error) {
		var a domain.Acquire
		if contractjson.DecodeObject(r.Body, 8192, &a) != nil {
			return nil, domain.Invalid
		}
		return c.Acquire(r.Context(), key, a)
	})
	register("POST "+Prefix+"releases", true, func(c usecase.Center, r *http.Request, key string) (any, error) {
		var v domain.Release
		if contractjson.DecodeObject(r.Body, 8192, &v) != nil {
			return nil, domain.Invalid
		}
		return c.Release(r.Context(), key, v)
	})
	return routes
}

func reply(w http.ResponseWriter, result any, err error) {
	if err == nil {
		_ = json.NewEncoder(w).Encode(result)
		return
	}
	status, code := 503, "UNAVAILABLE"
	var cycle domain.Cycle
	switch {
	case errors.As(err, &cycle):
		w.WriteHeader(422)
		_ = json.NewEncoder(w).Encode(cycle)
		return
	case errors.Is(err, domain.Incompatible):
		status, code = 422, "INCOMPATIBLE_CONSUMER"
	case errors.Is(err, domain.Invalid):
		status, code = 400, "INVALID_ARGUMENT"
	case errors.Is(err, domain.Unavailable):
		status, code = 404, "UNAVAILABLE"
	case errors.Is(err, domain.Replan):
		status, code = 409, "REPLAN_REQUIRED"
	case errors.Is(err, domain.Conflict):
		status, code = 409, "VERSION_CONFLICT"
	case errors.Is(err, domain.ReplayConflict):
		status, code = 409, "IDEMPOTENCY_CONFLICT"
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}
