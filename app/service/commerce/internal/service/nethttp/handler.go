package nethttp

import (
	"context"
	"embed"
	"encoding/json"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/xiak/matrix/api/contractjson"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

//go:embed workbench.html workbench.css workbench.js products.html products.js
var workbench embed.FS

type Identity func(context.Context, string) (string, string, error)
type endpoint func(*http.Request, usecase.Grant) (any, error)

func New(s usecase.Service, identity Identity, ready func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	for page, enabled := range map[string]bool{"workbench": s.Policy.Workbench != nil, "products": s.Policy.Publishing != nil} {
		if !enabled {
			continue
		}
		for ext, typ := range map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8"} {
			path := "/" + page + ext
			if ext == ".html" {
				path = "/" + page
			}
			mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RawQuery != "" || r.URL.ForceQuery {
					http.NotFound(w, r)
					return
				}
				name := page
				if ext == ".css" {
					name = "workbench"
				}
				asset, err := workbench.ReadFile(name + ext)
				if ext == ".html" && s.Policy.Publishing != nil && s.Policy.Workbench != nil {
					link := `<a href="/products">产品开发与发布中心</a>`
					if page == "products" {
						link = `<a href="/workbench">解决方案工作台</a>`
					}
					asset = []byte(strings.Replace(string(asset), "<!-- workspace-link -->", link, 1))
				}
				if err != nil {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", typ)
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
				w.Header().Set("Referrer-Policy", "no-referrer")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				_, _ = w.Write(asset)
			})
		}
	}
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if ready(r.Context()) != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	})
	route := func(pattern string, call endpoint) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			auth := r.Header.Values("Authorization")
			if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || len(auth[0]) <= 7 || len(auth[0]) > 8192 || r.URL.RawQuery != "" {
				reply(w, nil, usecase.Denied)
				return
			}
			account, user, err := identity(r.Context(), auth[0][7:])
			if err != nil {
				reply(w, nil, err)
				return
			}
			grant, err := s.Policy.Authorize(account, user, s.Now())
			if err != nil {
				reply(w, nil, err)
				return
			}
			if err := ready(r.Context()); err != nil {
				reply(w, nil, err)
				return
			}
			result, err := call(r, grant)
			reply(w, result, err)
		})
	}
	if s.Policy.Publishing != nil {
		route("GET /v1/products/bundle-quotes/{id}/shares/{binding}", func(r *http.Request, g usecase.Grant) (any, error) {
			return s.DeliveryStatement(r.Context(), g, r.PathValue("id"), r.PathValue("binding"))
		})
		route("POST /v1/products/bundle-quotes", func(r *http.Request, g usecase.Grant) (any, error) {
			var order usecase.DeliveryOrder
			if !decode(r, &order) {
				return nil, cost.Invalid
			}
			return s.QuoteDelivery(r.Context(), g, order)
		})
		route("GET /v1/products/bundle-quotes/{id}", func(r *http.Request, g usecase.Grant) (any, error) {
			return s.Delivery(r.Context(), g, r.PathValue("id"))
		})
		route("POST /v1/products/bundle-quotes/{id}/receipt", func(r *http.Request, g usecase.Grant) (any, error) {
			var usage usecase.DeliveryReceipt
			// Two pool readings cover all members, including cumulative
			// counters retained after cancellations, plus three snapshots.
			if !decodeLimited(r, &usage, 128<<10) {
				return nil, cost.Invalid
			}
			return nil, s.SettleDelivery(r.Context(), g, r.PathValue("id"), usage)
		})
		route("GET /v1/products", func(r *http.Request, g usecase.Grant) (any, error) { return s.Studio(r.Context(), g) })
		route("POST /v1/products", func(r *http.Request, g usecase.Grant) (any, error) {
			var c publication.Change
			if !decode(r, &c) {
				return nil, publication.Invalid
			}
			return nil, s.ChangePublication(r.Context(), g, c)
		})
		mux.HandleFunc("POST /v1/notification-dispatch", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			var q notification.DispatchRequest
			a := r.Header.Values("Authorization")
			if r.URL.RawQuery != "" || len(a) != 1 || !strings.HasPrefix(a[0], "Bearer ") || len(a[0]) > 256 || !decode(r, &q) {
				reply(w, nil, usecase.Denied)
				return
			}
			v, err := s.NotificationDispatch(r.Context(), a[0][7:], q)
			reply(w, v, err)
		})
		mux.HandleFunc("POST /v1/product-access", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			var q usecase.AccessRequest
			a := r.Header.Values("Authorization")
			if r.URL.RawQuery != "" || len(a) != 1 || !strings.HasPrefix(a[0], "Bearer ") || len(a[0]) > 256 || !decode(r, &q) {
				reply(w, nil, usecase.Denied)
				return
			}
			v, err := s.ProductAccess(r.Context(), a[0][7:], q)
			if err == publication.Upgraded {
				notification.ReplyUpgrade(w, r)
				return
			}
			reply(w, v, err)
		})
	}
	route("GET /v1/workbench", func(r *http.Request, g usecase.Grant) (any, error) { return s.Workspace(g) })
	route("POST /v1/workbench/compare", func(r *http.Request, g usecase.Grant) (any, error) {
		var v usecase.Comparison
		if !decode(r, &v) {
			return nil, quote.Invalid
		}
		return s.Compare(r.Context(), g, v)
	})
	route("POST /v1/solutions", func(r *http.Request, g usecase.Grant) (any, error) {
		var v usecase.Proposal
		if !decode(r, &v) {
			return nil, quote.Invalid
		}
		return s.Publish(r.Context(), g, v)
	})
	route("GET /v1/solutions/{id}", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.Export(r.Context(), g, r.PathValue("id"))
	})
	route("POST /v1/solutions/{id}/accept", func(r *http.Request, g usecase.Grant) (any, error) {
		var v struct {
			Fingerprint string `json:"fingerprint"`
		}
		if !decode(r, &v) {
			return nil, quote.Invalid
		}
		at, err := s.Accept(r.Context(), g, r.PathValue("id"), v.Fingerprint)
		return map[string]any{"confirmed": at}, err
	})
	route("GET /v1/offers", func(r *http.Request, g usecase.Grant) (any, error) {
		if len(g.Products) == 0 {
			return nil, usecase.Denied
		}
		return s.Catalog(g), nil
	})
	route("POST /v1/evaluations", func(r *http.Request, g usecase.Grant) (any, error) {
		var in quote.Request
		if !decode(r, &in) {
			return nil, quote.Invalid
		}
		return s.Evaluate(g, in)
	})
	route("POST /v1/quotes", func(r *http.Request, g usecase.Grant) (any, error) {
		var in quote.Selection
		if !decode(r, &in) {
			return nil, quote.Invalid
		}
		return s.Issue(r.Context(), g, in)
	})
	route("GET /v1/quotes/{id}", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.Lookup(r.Context(), g, r.PathValue("id"))
	})
	route("POST /v1/quotes/{id}/confirm", func(r *http.Request, g usecase.Grant) (any, error) {
		var in struct {
			Fingerprint string `json:"fingerprint"`
		}
		if !decode(r, &in) {
			return nil, quote.Invalid
		}
		return s.Confirm(r.Context(), g, r.PathValue("id"), in.Fingerprint)
	})
	route("POST /v1/measurements", func(r *http.Request, g usecase.Grant) (any, error) {
		f := cost.Fact{Quantity: -1}
		if !decode(r, &f) {
			return nil, cost.Invalid
		}
		return nil, s.Measure(r.Context(), g, f)
	})
	route("POST /v1/studies/{id}/observations", func(r *http.Request, g usecase.Grant) (any, error) {
		var observation cost.Observation
		if !decode(r, &observation) {
			return nil, cost.Invalid
		}
		return nil, s.Observe(r.Context(), g, r.PathValue("id"), observation)
	})
	route("GET /v1/studies/{id}/fleet-margin", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.FleetMargin(r.Context(), g, r.PathValue("id"))
	})
	route("GET /v1/studies/{id}/capacity", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.Capacity(r.Context(), g, r.PathValue("id"))
	})
	route("POST /v1/studies/{id}/maintenance", func(r *http.Request, g usecase.Grant) (any, error) {
		var input usecase.MaintenanceRequest
		if !decode(r, &input) {
			return nil, cost.Invalid
		}
		return nil, s.MaintainPool(r.Context(), g, r.PathValue("id"), input)
	})
	route("POST /v1/studies/{id}/releases", func(r *http.Request, g usecase.Grant) (any, error) {
		var input usecase.ReleaseReservation
		if !decode(r, &input) {
			return nil, quote.Invalid
		}
		return nil, s.Release(r.Context(), g, r.PathValue("id"), input)
	})
	route("POST /v1/studies/{id}/calibrations", func(r *http.Request, g usecase.Grant) (any, error) {
		var input cost.Observation
		if !decode(r, &input) {
			return nil, quote.Invalid
		}
		return nil, s.Calibrate(r.Context(), g, r.PathValue("id"), input)
	})
	route("GET /v1/studies/{id}/margin/{version}", func(r *http.Request, g usecase.Grant) (any, error) {
		version, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
		if err != nil || version <= 0 {
			return nil, quote.Invalid
		}
		return s.MarginAt(r.Context(), g, r.PathValue("id"), version)
	})
	route("GET /v1/studies/{id}/solution-margin/{version}", func(r *http.Request, g usecase.Grant) (any, error) {
		version, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
		if err != nil || version <= 0 {
			return nil, quote.Invalid
		}
		return s.SolutionMarginAt(r.Context(), g, r.PathValue("id"), version)
	})
	route("GET /v1/studies/{id}/solution-margin", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.SolutionMargin(r.Context(), g, r.PathValue("id"))
	})
	route("GET /v1/studies/{id}/margin", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.Margin(r.Context(), g, r.PathValue("id"))
	})
	route("POST /v1/token-studies/{id}/estimates", func(r *http.Request, g usecase.Grant) (any, error) {
		var v usecase.TokenRequest
		if !decode(r, &v) {
			return nil, cost.Invalid
		}
		e, err := s.EstimateTokens(r.Context(), g, r.PathValue("id"), v)
		if err != nil {
			return nil, err
		}
		// A collector needs the approved cap, never the private price book.
		return map[string]any{"call": e.Call, "limit": e.Limit, "expected": e.Expected}, nil
	})
	route("POST /v1/token-studies/{id}/usage", func(r *http.Request, g usecase.Grant) (any, error) {
		u := cost.TokenUsage{Usage: cost.Tokens{Input: -1, Output: -1, Cached: -1}}
		if !decode(r, &u) {
			return nil, cost.Invalid
		}
		return nil, s.RecordTokens(r.Context(), g, r.PathValue("id"), u)
	})
	route("GET /v1/token-studies/{id}/margin", func(r *http.Request, g usecase.Grant) (any, error) {
		return s.TokenMargin(r.Context(), g, r.PathValue("id"))
	})
	costs := func(r *http.Request, g usecase.Grant) (any, error) {
		return s.Costs(r.Context(), g, r.PathValue("period"))
	}
	route("GET /v1/costs", costs)
	route("GET /v1/costs/{period}", costs)
	return mux
}
func decode(r *http.Request, out any) bool {
	return decodeLimited(r, out, 32768)
}
func decodeLimited(r *http.Request, out any, limit int64) bool {
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && ct == "application/json" && contractjson.DecodeObject(r.Body, limit, out) == nil
}
func reply(w http.ResponseWriter, out any, err error) {
	status := http.StatusOK
	if err != nil {
		status = 503
		code := "unavailable"
		switch err {
		case usecase.Denied, publication.Denied:
			status = 403
		case usecase.Missing:
			status = 404
		case quote.Invalid, cost.Invalid, publication.Invalid:
			status = 400
		case cost.Exhausted, quote.Budget, quote.Outside, quote.Overflow, cost.Overflow, cost.Incomplete:
			status = 422
		case quote.Stale, quote.Unavailable, cost.Closed, cost.Conflict, publication.Conflict:
			status = 409
		}
		if status != 503 {
			code = err.Error()
		}
		out = map[string]string{"error": code}
	}
	if out == nil {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
