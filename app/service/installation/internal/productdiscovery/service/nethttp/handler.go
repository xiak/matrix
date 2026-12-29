package nethttp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	installationv1 "github.com/xiak/matrix/api/installation/v1"
	"github.com/xiak/matrix/app/service/installation/internal/productdiscovery"
)

type Workflow interface {
	List(context.Context, string, string) (installationv1.InstalledProductList, error)
	Readiness(context.Context) installationv1.Readiness
}

type Config struct {
	EnableApplications bool
	EnableServices     bool
	Directory          func() (productdiscovery.Directory, error)
	NewRequestID       func() (string, error)
}

type handler struct {
	workflow Workflow
	config   Config
}

var requestIDPattern = regexp.MustCompile(`^request-[0-9a-f]{32}$`)

func NewHandler(workflow Workflow, config Config) (http.Handler, error) {
	if workflow == nil {
		return nil, errors.New("product discovery workflow is required")
	}
	if config.NewRequestID == nil {
		config.NewRequestID = randomRequestID
	}
	value := &handler{workflow: workflow, config: config}
	mux := http.NewServeMux()
	mux.HandleFunc("/ready", value.serveReadiness)
	mux.HandleFunc("/v1/installed-products", value.serveInstalledProducts)
	if config.EnableServices {
		gateway := value.serviceGateway(&http.Transport{
			ResponseHeaderTimeout: 15 * time.Second, DisableKeepAlives: true,
		})
		mux.Handle("/managed-services/v1/", gateway)
		if config.EnableApplications {
			mux.Handle("/paas/v1/", gateway)
			mux.Handle("/devops/v1/", gateway)
		}
	}
	mux.HandleFunc("/", value.serveUnknown)
	return value.securityHeaders(mux), nil
}

func (value *handler) serveReadiness(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.Method != http.MethodGet {
		writeProblem(response, requestID, http.StatusMethodNotAllowed,
			"installation.method.invalid", "Method not allowed")
		return
	}
	if !validEmptyRequest(request) {
		writeProblem(response, requestID, http.StatusBadRequest,
			"installation.request.invalid", "Readiness request is invalid")
		return
	}
	result := value.workflow.Readiness(request.Context())
	if installationv1.ValidateReadiness(result) != nil {
		writeProblem(response, requestID, http.StatusServiceUnavailable,
			"installation.unavailable", "Installation discovery is unavailable")
		return
	}
	status := http.StatusOK
	if result.State != installationv1.ReadinessReady {
		status = http.StatusServiceUnavailable
	}
	writeJSON(response, status, result)
}

func (value *handler) serveInstalledProducts(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.Method != http.MethodGet {
		writeProblem(response, requestID, http.StatusMethodNotAllowed,
			"installation.method.invalid", "Method not allowed")
		return
	}
	if !validEmptyRequest(request) {
		writeProblem(response, requestID, http.StatusBadRequest,
			"installation.request.invalid", "Installed-product request is invalid")
		return
	}
	credential := request.Header.Get("Authorization")
	if credential == "" {
		writeProblem(response, requestID, http.StatusUnauthorized,
			"installation.authentication.failed", "Authentication failed")
		return
	}
	result, err := value.workflow.List(request.Context(), credential, requestID)
	if err != nil {
		value.writeWorkflowError(response, requestID, err)
		return
	}
	if installationv1.ValidateInstalledProductList(result) != nil {
		writeProblem(response, requestID, http.StatusServiceUnavailable,
			"installation.unavailable", "Installation discovery is unavailable")
		return
	}
	writeJSON(response, http.StatusOK, result)
}

func (value *handler) serveUnknown(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	writeProblem(response, requestID, http.StatusNotFound,
		"installation.route.notfound", "Route not found")
}

func (value *handler) beginRequest(response http.ResponseWriter) (string, bool) {
	requestID, err := value.config.NewRequestID()
	if err != nil || !requestIDPattern.MatchString(requestID) {
		writeProblem(response, "request-unavailable", http.StatusServiceUnavailable,
			"installation.unavailable", "Installation discovery is unavailable")
		return "", false
	}
	response.Header().Set("Matrix-Request-ID", requestID)
	return requestID, true
}

func (value *handler) writeWorkflowError(
	response http.ResponseWriter,
	requestID string,
	err error,
) {
	switch {
	case errors.Is(err, productdiscovery.ErrInvalidArgument):
		writeProblem(response, requestID, http.StatusBadRequest,
			"installation.request.invalid", "Installed-product request is invalid")
	case errors.Is(err, productdiscovery.ErrUnauthenticated):
		writeProblem(response, requestID, http.StatusUnauthorized,
			"installation.authentication.failed", "Authentication failed")
	case errors.Is(err, productdiscovery.ErrPermissionDenied):
		writeProblem(response, requestID, http.StatusForbidden,
			"installation.authorization.denied", "Permission denied")
	default:
		writeProblem(response, requestID, http.StatusServiceUnavailable,
			"installation.unavailable", "Installation discovery is unavailable")
	}
}

func (value *handler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		response.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		response.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(response, request)
	})
}

func validEmptyRequest(request *http.Request) bool {
	return request.URL.RawQuery == "" && request.ContentLength == 0 &&
		len(request.TransferEncoding) == 0 &&
		request.Header.Get("Content-Encoding") == ""
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}

func writeProblem(
	response http.ResponseWriter,
	requestID string,
	status int,
	code string,
	title string,
) {
	problem := installationv1.Problem{
		Type:      "https://errors.matrix.xiak.com/" + code,
		Title:     title,
		Status:    status,
		Code:      code,
		RequestID: requestID,
	}
	response.Header().Set("Content-Type", "application/problem+json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(problem)
}

func randomRequestID() (string, error) {
	var data [16]byte
	if _, err := io.ReadFull(rand.Reader, data[:]); err != nil {
		return "", err
	}
	return "request-" + hex.EncodeToString(data[:]), nil
}

// Only a committed admission can expose its installed API. All destinations
// are operator-owned. No package or user can specify a URL, cookie or host.
func serviceRoute(path string) (id, prefix, upstream string) {
	switch {
	case strings.HasPrefix(path, "/paas/v1/"):
		return "application-paas", "/paas", "paas-api:8080"
	case strings.HasPrefix(path, "/devops/v1/"):
		return "devops", "/devops", "devops-api:8080"
	case strings.HasPrefix(path, "/managed-services/v1/"):
		return "", "", "matrix-managed-api:8080"
	}
	return "", "", ""
}

func coversRuntime(services []installationv1.InstalledService, path string) bool {
	id, _, host := serviceRoute(path)
	if host == "" {
		return false
	}
	for _, s := range services {
		if s.RuntimeID() == id {
			return true
		}
	}
	return false
}

func (value *handler) serviceGateway(transport http.RoundTripper) http.Handler {
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme = "http"
		_, prefix, host := serviceRoute(r.In.URL.Path)
		r.Out.URL.Host = host
		r.Out.URL.Path = strings.TrimPrefix(r.In.URL.Path, prefix)
		r.Out.Host = r.Out.URL.Host
		r.Out.Header = make(http.Header)
		names := []string{"Authorization", "Content-Type", "Accept", "Idempotency-Key", "If-Match"}
		if strings.HasPrefix(r.In.URL.Path, "/devops/v1/source-ingress/") {
			names = []string{"Content-Type"}
			sourcev1.ForwardWebhookHeaders(r.Out.Header, r.In.Header)
		}
		for _, name := range names {
			for _, item := range r.In.Header.Values(name) {
				r.Out.Header.Add(name, item)
			}
		}
		r.Out.Trailer = nil
	}, ModifyResponse: func(r *http.Response) error {
		headers := make(http.Header)
		for _, name := range []string{"Content-Type", "X-Request-ID", "ETag", "Retry-After"} {
			if v := r.Header.Get(name); v != "" {
				headers.Set(name, v)
			}
		}
		if route := r.Header.Get("Location"); strings.HasPrefix(route, "/managed-services/v1/") {
			headers.Set("Location", "/api/platform"+route)
		} else if strings.HasPrefix(route, "/v1/") && r.Request != nil {
			switch r.Request.URL.Host {
			case "paas-api:8080":
				headers.Set("Location", "/api/platform/paas"+route)
			case "devops-api:8080":
				headers.Set("Location", "/api/platform/devops"+route)
			}
		}
		if location := r.Header.Get("Operation-Location"); strings.HasPrefix(location, "/v1/") && r.Request != nil && r.Request.URL.Host == "paas-api:8080" {
			headers.Set("Operation-Location", "/api/platform/paas"+location)
		}
		r.Header = headers
		r.Trailer = nil
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) }}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID, ok := value.beginRequest(w)
		if !ok {
			return
		}
		// Provider deliveries are authenticated by the registered source adapter.
		// No user credential or caller-supplied authority travels with them.
		if strings.HasPrefix(r.URL.Path, "/devops/v1/source-ingress/") {
			if value.config.Directory == nil || r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) > 0 ||
				len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 || len(strings.Split(r.URL.Path, "/")) != 6 || strings.Contains(r.URL.Path, "//") {
				value.writeWorkflowError(w, requestID, productdiscovery.ErrInvalidArgument)
				return
			}
			snapshot, err := value.config.Directory()
			if err != nil || installationv1.ValidateServiceDirectory(snapshot.Services, snapshot.PausedServices) != nil {
				value.writeWorkflowError(w, requestID, productdiscovery.ErrUnavailable)
				return
			}
			value.forwardAdmitted(w, r, requestID, proxy, snapshot.Services, snapshot.PausedServices)
			return
		}
		if len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") == "" {
			value.writeWorkflowError(w, requestID, productdiscovery.ErrUnauthenticated)
			return
		}
		if (r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodPut && r.Method != http.MethodPatch) || r.URL.RawPath != "" || r.Header.Get("Content-Encoding") != "" || len(r.Trailer) != 0 {
			value.writeWorkflowError(w, requestID, productdiscovery.ErrInvalidArgument)
			return
		}
		inventory, err := value.workflow.List(r.Context(), r.Header.Get("Authorization"), requestID)
		if err != nil {
			value.writeWorkflowError(w, requestID, err)
			return
		}
		if installationv1.ValidateInstalledProductList(inventory) != nil {
			value.writeWorkflowError(w, requestID, productdiscovery.ErrUnavailable)
			return
		}
		value.forwardAdmitted(w, r, requestID, proxy, inventory.Services, inventory.PausedServices)
	})
}

// Both user requests and provider callbacks must use the same authenticated
// projection. Paused entries identify a maintenance window, never a route.
func (value *handler) forwardAdmitted(w http.ResponseWriter, r *http.Request, requestID string, proxy http.Handler, active, paused []installationv1.InstalledService) {
	switch {
	case paused != nil && len(active) == 0 || coversRuntime(paused, r.URL.Path):
		value.writeWorkflowError(w, requestID, productdiscovery.ErrUnavailable)
	case coversRuntime(active, r.URL.Path):
		proxy.ServeHTTP(w, r)
	default:
		value.serveUnknown(w, r)
	}
}
