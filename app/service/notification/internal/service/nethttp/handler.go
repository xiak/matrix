package nethttp

import (
	"context"
	"embed"
	"encoding/json"
	"github.com/xiak/matrix/api/contractjson"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
	"net/http"
	"strings"
)

//go:embed inbox.html inbox.css inbox.js
var assets embed.FS

func New(s usecase.Router, authenticate func(string, string, string) string, meter func(string) string, poolMeter, operator func(string) bool, dispatcher *usecase.Dispatcher, ready func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	readMeter := func(pool bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			auth := r.Header.Values("Authorization")
			if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
				w.WriteHeader(403)
				return
			}
			id := meter(auth[0][7:])
			if !pool && id == "" || pool && !poolMeter(auth[0][7:]) {
				w.WriteHeader(403)
				return
			}
			channel := r.PathValue("channel")
			if channel != "inbox" && channel != "webhook" && channel != "email" {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if pool {
				_ = json.NewEncoder(w).Encode(s.Usage.ReadPool(channel))
			} else {
				_ = json.NewEncoder(w).Encode(s.Usage.Read(id, channel))
			}
		}
	}
	mux.HandleFunc("POST /v1/pool-meters/webhook/flush", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || !poolMeter(auth[0][7:]) {
			w.WriteHeader(403)
			return
		}
		if r.ContentLength != 0 {
			w.WriteHeader(400)
			return
		}
		if e := s.FlushWebhooks(); e != nil {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(204)
	})
	if dispatcher != nil {
		mux.HandleFunc("POST /v1/dispatch-pools/transfer", func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Values("Authorization")
			if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || !operator(auth[0][7:]) {
				w.WriteHeader(403)
				return
			}
			var op usecase.SiteTransfer
			if r.Header.Get("Content-Type") != "application/json" || contractjson.DecodeObject(r.Body, 1024, &op) != nil {
				w.WriteHeader(400)
				return
			}
			switch dispatcher.Transfer(r.Context(), op) {
			case nil:
				w.WriteHeader(204)
			case domain.Denied:
				w.WriteHeader(403)
			case domain.Conflict:
				w.WriteHeader(409)
			default:
				w.WriteHeader(503)
			}
		})
		mux.HandleFunc("GET /v1/dispatch-pools", func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Values("Authorization")
			if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || !poolMeter(auth[0][7:]) {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dispatcher.Status())
		})
	}
	mux.HandleFunc("GET /v1/meters/{channel}", readMeter(false))
	mux.HandleFunc("GET /v1/pool-meters/{channel}", readMeter(true))
	for path, typ := range map[string]string{"inbox": "text/html", "inbox.css": "text/css", "inbox.js": "text/javascript"} {
		mux.HandleFunc("GET /"+path, func(w http.ResponseWriter, r *http.Request) {
			name := path
			if name == "inbox" {
				name += ".html"
			}
			raw, err := assets.ReadFile(name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", typ+"; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
			w.Write(raw)
		})
	}
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if ready(r.Context()) != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	})
	route := func(path string, call func(*http.Request, string) (any, error)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			a := r.Header.Values("Authorization")
			if len(a) != 1 || !strings.HasPrefix(a[0], "Bearer ") {
				w.WriteHeader(403)
				return
			}
			if len(r.Header.Values("X-Matrix-Subscription")) > 1 || len(r.Header.Values("X-Matrix-Tenant")) > 1 {
				w.WriteHeader(403)
				return
			}
			b := authenticate(a[0][7:], r.Header.Get("X-Matrix-Subscription"), r.Header.Get("X-Matrix-Tenant"))
			if b == "" {
				w.WriteHeader(403)
				return
			}
			v, err := call(r, b)
			if err != nil {
				switch err {
				case domain.Invalid:
					w.WriteHeader(400)
				case domain.Denied:
					w.WriteHeader(403)
				case domain.Upgraded:
					if path == "POST /v1/messages" && r.Header.Get("X-Matrix-Subscription") != "" && r.Header.Get("X-Matrix-Tenant") != "" {
						notification.ReplyUpgrade(w, r)
					} else {
						w.WriteHeader(403)
					}
				case domain.Missing:
					w.WriteHeader(404)
				case domain.Conflict:
					w.WriteHeader(409)
				case domain.Limited:
					w.WriteHeader(429)
				default:
					w.WriteHeader(503)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		})
	}
	route("POST /v1/messages", func(r *http.Request, b string) (any, error) {
		var m domain.Message
		if r.Header.Get("Content-Type") != "application/json" || contractjson.DecodeObject(r.Body, 2048, &m) != nil {
			return nil, domain.Invalid
		}
		return s.Send(r.Context(), b, m)
	})
	route("GET /v1/messages", func(r *http.Request, b string) (any, error) {
		return s.Recent(r.Context(), b)
	})
	route("GET /v1/messages/{id}", func(r *http.Request, b string) (any, error) {
		return s.Receipt(r.Context(), b, r.PathValue("id"), false)
	})
	route("POST /v1/messages/{id}/replay", func(r *http.Request, b string) (any, error) {
		if r.ContentLength != 0 {
			return nil, domain.Invalid
		}
		return s.Receipt(r.Context(), b, r.PathValue("id"), true)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			w.WriteHeader(400)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
