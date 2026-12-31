// Package web serves the independent Matrix console.
// The browser talks only to public APIs exposed by APISIX; this process owns no
// authority credential and never proxies user requests.
package web

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const APIVersion = "ui.matrix.xiak.com/v1"

// These documents belong to the static transport boundary. They remain
// available even when the application route itself cannot be admitted.
//
//go:embed bad-request.html bad-request.css
var transportProblemContent embed.FS

var inlineScript = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
var directoryKey = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var enterpriseKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

var clientViewQueryKeys = map[string]struct{}{
	"association": {}, "category": {}, "check": {}, "environment": {},
	"id": {}, "kind": {}, "method": {}, "q": {}, "read": {}, "region": {},
	"resource": {}, "retention": {}, "scope": {}, "state": {}, "tab": {}, "topic": {},
}

type readiness struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
}

func NewHandler(content embed.FS) http.Handler {
	assets, err := fs.Sub(content, "assets")
	if err != nil {
		panic("embedded control-plane assets are missing")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", serveReadiness)
	mux.HandleFunc("GET /console/gitlab-return/{$}", serveOAuthReturn)
	mux.HandleFunc("GET /console/jira-return/{$}", serveOAuthReturn)
	mux.HandleFunc("GET /_matrix/bad-request.css", serveBadRequestStyle)
	mux.HandleFunc("GET /", serveStatic(assets))
	return securityHeaders(mux)
}

// Keep the redirect separate from application code and storage. The opener
// listens only while the corresponding state is pending in this origin.
func serveOAuthReturn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.ContentLength > 0 || len(r.TransferEncoding) > 0 || len(r.URL.RawQuery) > 4096 || r.URL.EscapedPath() != "/console/gitlab-return/" && r.URL.EscapedPath() != "/console/jira-return/" {
		writeProblem(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	const page = `<!doctype html><html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GitLab 账号授权 · Matrix</title></head><body>
<script>(() => {
const q = new URLSearchParams(location.search);
history.replaceState(null, "", location.pathname);
const state = q.get("state"), code = q.get("code");
if (q.getAll("state").length !== 1 || !/^[a-f0-9]{64}$/.test(state || "") || !window.BroadcastChannel) {
  // A provider account switch can lose the original state. Never guess the
  // pending request or pass an unbound code to a different tab.
  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("return-title").textContent = "无法匹配授权请求";
    document.getElementById("return-hint").textContent = "请先在 GitLab 中登录要连接的账号，再回到原来的 Matrix 标签页。如果仍在等待授权，请取消本次请求，重新发起连接。";
    document.getElementById("return-en").textContent = "Sign in to the intended GitLab account first. Return to your original Matrix tab, cancel any pending request and start the connection again.";
  });
  return;
}
const accepted = !q.has("error") && q.getAll("code").length === 1 && /^[A-Za-z0-9_-]{20,256}$/.test(code || "");
const channel = new BroadcastChannel("matrix.gitlab." + state);
channel.postMessage({state, code: accepted ? code : ""});
channel.close();
})();</script>
<link rel="stylesheet" href="/_matrix/bad-request.css">
<main><img src="/brand/matrix-horizontal-cyan.svg" alt="Matrix Cloud">
<section aria-labelledby="return-title">
<p class="code">GitLab OAuth</p>
<h1 id="return-title">返回 Matrix</h1>
<p id="return-hint">请切回发起授权的标签页，查看授权结果并核对 GitLab 账号。你可以关闭本页。</p>
<p class="secondary" id="return-en" lang="en">Return to the original Matrix tab to check your GitLab connection. You can close this tab.</p>
</section></main></body></html>`
	name, content := "gitlab-return.html", page
	if r.URL.Path == "/console/jira-return/" {
		name = "jira-return.html"
		content = strings.NewReplacer("GitLab", "Jira", "matrix.gitlab.", "matrix.jira.", "[A-Za-z0-9_-]{20,256}", `[A-Za-z0-9._~+\/=-]{6,2048}`).Replace(page)
	}
	writeStatic(w, http.StatusOK, name, []byte(content))
}

func serveStatic(assets fs.FS) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		if request.ContentLength > 0 || len(request.TransferEncoding) > 0 ||
			strings.Contains(request.URL.Path, `\`) {
			writeProblem(response, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		assetName, pageRequest := staticAssetName(request.URL.Path)
		if assetName == "" {
			writeProblem(response, http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		if !validStaticQuery(request, assetName) {
			if path.Ext(assetName) == ".html" {
				serveBadRequestDocument(response)
			} else {
				writeProblem(response, http.StatusBadRequest, "INVALID_REQUEST")
			}
			return
		}
		asset, err := fs.ReadFile(assets, assetName)
		if err != nil {
			if !pageRequest || !errors.Is(err, fs.ErrNotExist) {
				http.NotFound(response, request)
				return
			}
			asset, err = fs.ReadFile(assets, "404.html")
			if err != nil {
				panic("embedded control-plane 404 page is missing")
			}
			writeStatic(response, http.StatusNotFound, "404.html", asset)
			return
		}
		writeStatic(response, http.StatusOK, assetName, asset)
	}
}

func staticAssetName(requestPath string) (string, bool) {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") {
		return "", false
	}
	cleaned := path.Clean(requestPath)
	relative := strings.TrimPrefix(cleaned, "/")
	if relative == "." || relative == "" {
		return "index.html", true
	}
	if relative == ".." || strings.HasPrefix(relative, "../") {
		return "", false
	}
	if path.Ext(relative) == "" {
		return path.Join(relative, "index.html"), true
	}
	return relative, false
}

func validStaticQuery(request *http.Request, assetName string) bool {
	if request.URL.RawQuery == "" {
		return true
	}
	if len(request.URL.RawQuery) > 2048 {
		return false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(values) == 0 {
		return false
	}
	extension, route := path.Ext(assetName), path.Dir(assetName)
	if extension != ".txt" && extension != ".html" {
		return false
	}
	consoleRoute := route == "console" || strings.HasPrefix(route, "console/")
	// The static handler serves the same bytes for these links as for the
	// plain document. IAM resolves providers and permissions after sign-in.
	viewKeys := len(values)
	if values.Has("_rsc") {
		viewKeys--
	}
	for key, entries := range values {
		if len(entries) != 1 || !validStaticQueryValue(key, entries[0]) {
			return false
		}
		if key == "_rsc" {
			if extension != ".txt" {
				return false
			}
			continue
		}
		if !consoleRoute {
			return false
		}
		switch key {
		case "sso":
			if route != "console" || viewKeys != 1 || (entries[0] != "failed" && entries[0] != "logout" && entries[0] != "local-logout") {
				return false
			}
		case "provider":
			if route != "console/access/user-sso" || viewKeys != 1 || !directoryKey.MatchString(entries[0]) {
				return false
			}
		case "section":
			if route != "console/access/settings" || viewKeys != 1 ||
				(entries[0] != "personal-security" && entries[0] != "account-security" && entries[0] != "sign-in") {
				return false
			}
		case "service", "view", "item", "action":
			if route == "console/access/tenants" && key == "action" && viewKeys == 1 && entries[0] == "create" {
				continue
			}
			if route != "console" || !validOverviewQuery(values, viewKeys) {
				return false
			}
		default:
			if _, accepted := clientViewQueryKeys[key]; !accepted {
				return false
			}
		}
	}
	return true
}

// Only the overview document hosts these destinations. The query describes
// the visible screen, never the account or permission used by the API.
func validOverviewQuery(values url.Values, count int) bool {
	if values.Has("service") {
		view := values.Get("view")
		if values.Has("tab") {
			if !directoryKey.MatchString(values.Get("tab")) {
				return false
			}
			count--
		}
		return values.Get("service") == "devops" &&
			(count == 1 || count == 2 && (view == "pipelines" || view == "environments"))
	}
	switch values.Get("view") {
	case "products":
		return count == 1 || count == 2 && directoryKey.MatchString(values.Get("item"))
	case "enterprises":
		if values.Has("id") {
			return enterpriseKey.MatchString(values.Get("id")) &&
				(count == 2 || count == 3 && values.Get("action") == "add")
		}
		return count == 1 || count == 2 && values.Get("action") == "create"
	case "organization", "status", "grants":
		return count == 1
	}
	return false
}

func validStaticQueryValue(key, value string) bool {
	if value == "" || len(value) > 256 || !utf8.ValidString(value) {
		return false
	}
	text := key == "q" || key == "environment"
	return strings.IndexFunc(value, func(character rune) bool {
		return unicode.IsControl(character) || (!text && unicode.IsSpace(character))
	}) < 0
}

func serveBadRequestDocument(response http.ResponseWriter) {
	document, err := transportProblemContent.ReadFile("bad-request.html")
	if err != nil {
		panic("embedded bad-request document is missing")
	}
	writeStatic(response, http.StatusBadRequest, "bad-request.html", document)
}

func serveBadRequestStyle(response http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || request.ContentLength > 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	stylesheet, err := transportProblemContent.ReadFile("bad-request.css")
	if err != nil {
		panic("embedded bad-request stylesheet is missing")
	}
	writeStatic(response, http.StatusOK, "bad-request.css", stylesheet)
}

func writeStatic(response http.ResponseWriter, status int, assetName string, asset []byte) {
	extension := path.Ext(assetName)
	contentType := mime.TypeByExtension(extension)
	// The offline font and favicon also run on hosts with no MIME registry.
	switch extension {
	case ".woff2":
		contentType = "font/woff2"
	case ".ico":
		contentType = "image/x-icon"
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	response.Header().Set("Content-Type", contentType)
	if extension == ".html" {
		response.Header().Set("Content-Security-Policy", staticContentSecurityPolicy(asset))
	}
	if strings.HasPrefix(assetName, "_next/static/") {
		response.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		response.Header().Set("Cache-Control", "no-store")
	}
	response.WriteHeader(status)
	_, _ = response.Write(asset)
}

func serveReadiness(response http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || request.ContentLength > 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	writeJSON(response, http.StatusOK, readiness{
		APIVersion: APIVersion, Kind: "PaaSUIReadiness", State: "READY",
	})
}

// Authorize only scripts in the document being served. A site-wide union grows
// with every route and can overflow the release gateway response-header buffer.
func staticContentSecurityPolicy(page []byte) string {
	hashes := map[string]struct{}{}
	for _, match := range inlineScript.FindAllSubmatch(page, -1) {
		if len(match) != 2 || len(match[1]) == 0 {
			continue
		}
		digest := sha256.Sum256(match[1])
		hashes["'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'"] = struct{}{}
	}
	allowedScripts := make([]string, 0, len(hashes)+1)
	allowedScripts = append(allowedScripts, "'self'")
	for hash := range hashes {
		allowedScripts = append(allowedScripts, hash)
	}
	sort.Strings(allowedScripts[1:])
	return "default-src 'none'; script-src " + strings.Join(allowedScripts, " ") +
		"; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self';" +
		" form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; worker-src 'none'"
}

func securityHeaders(next http.Handler) http.Handler {
	contentSecurityPolicy := staticContentSecurityPolicy(nil)
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Security-Policy", contentSecurityPolicy)
		response.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(response, request)
	})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}

func writeProblem(response http.ResponseWriter, status int, code string) {
	response.Header().Set("Content-Type", "application/problem+json")
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Code       string `json:"code"`
	}{APIVersion: APIVersion, Kind: "Problem", Code: code})
}

func Serve(ctx context.Context, address string, handler http.Handler) error {
	if ctx == nil || address == "" || handler == nil {
		return errors.New("Matrix UI server configuration is invalid")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return errors.New("Matrix UI listener cannot start")
	}
	defer listener.Close()
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 32 * 1024,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("Matrix UI server stopped unexpectedly")
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			return errors.New("Matrix UI server cannot stop gracefully")
		}
		return nil
	}
}
