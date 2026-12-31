package main

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/xiak/matrix/app/ui/platform/internal/web"
)

func TestHandlerServesNextControlPlane(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	web.NewHandler(content).ServeHTTP(response, request)
	if response.Code != http.StatusOK ||
		!strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") ||
		response.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("control-plane response is incomplete: status=%d headers=%v", response.Code, response.Header())
	}
	body := response.Body.String()
	// Static HTML must show an accessible restoration state. The browser checks
	// its existing session before exposing a password form or protected content.
	for _, required := range []string{`role="status"`, `data-theme="dark"`, "Matrix Control Plane", "/_next/static/"} {
		if !strings.Contains(body, required) {
			t.Fatalf("control plane is missing %q", required)
		}
	}
	forbiddenRemoteAsset := regexp.MustCompile(`(?i)(?:src|href)=["']https?://`)
	if forbiddenRemoteAsset.MatchString(body) {
		t.Fatal("offline control plane references an external asset")
	}
	if regexp.MustCompile(`(?i)<[^>]+\sstyle\s*=`).MatchString(body) {
		t.Fatal("static login contains a CSP-blocked inline style attribute")
	}
}

func TestHandlerServesNestedRouteAndHashedAsset(t *testing.T) {
	handler := web.NewHandler(content)
	for _, path := range []string{"/console/messages/", "/console/applications/", "/console/logs/", "/console/logs/search/", "/console/logs/topics/", "/console/logs/collection/", "/console/devops/pipelines/", "/console/devops/environments/", "/console/observability/health/", "/console/observability/alerts/", "/console/audit/", "/console/access/users/", "/console/access/create-user/", "/console/access/groups/", "/console/access/policies/", "/console/access/roles/", "/console/access/providers/", "/console/access/user-sso/", "/console/access/federations/", "/console/access/keys/", "/console/access/settings/", "/console/access/tenants/"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Matrix Control Plane") {
			t.Fatalf("service route %s: status=%d", path, response.Code)
		}
	}
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/console/quotas/", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Matrix Control Plane") {
		t.Fatalf("nested Next route status=%d body=%s", page.Code, page.Body.String())
	}
	assetPattern := regexp.MustCompile(`(?:src|href)="(/_next/static/[^"]+\.(?:js|css))"`)
	match := assetPattern.FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("nested route does not reference a hashed static asset")
	}
	asset := httptest.NewRecorder()
	handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, match[1], nil))
	if asset.Code != http.StatusOK ||
		asset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("hashed asset response status=%d headers=%v", asset.Code, asset.Header())
	}
}

func TestHandlerServesClientNavigationPrefetch(t *testing.T) {
	handler := web.NewHandler(content)
	// These are the URLs requested by Next's client router, including a dynamic
	// route segment. A successful HTML fallback would still break prefetching.
	for _, path := range []string{
		"/console/__next.console.__PAGE__.txt?_rsc=probe",
		"/console/access/__next.console.access.__PAGE__.txt?_rsc=probe",
		"/console/access/roles/__next.console.access.$d$view.__PAGE__.txt?_rsc=probe",
	} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusOK ||
				!strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") ||
				response.Body.Len() == 0 ||
				strings.HasPrefix(response.Body.String(), "<!DOCTYPE") {
				t.Fatalf("client navigation segment unavailable: status=%d headers=%v", response.Code, response.Header())
			}
		})
	}
}

func TestDocumentCSPRemainsScopedAndFitsTheReleaseGateway(t *testing.T) {
	handler := web.NewHandler(content)
	inlineScript := regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
	targets := []string{"/", "/missing-document/", "/ready", "/_next/static/missing.js"}
	err := fs.WalkDir(content, "assets", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(name, ".html") {
			targets = append(targets, "/"+strings.TrimPrefix(name, "assets/"))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, target, nil))
			policy := response.Header().Get("Content-Security-Policy")
			expected := map[string]bool{}
			if strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
				for _, match := range inlineScript.FindAllSubmatch(response.Body.Bytes(), -1) {
					if len(match[1]) == 0 {
						continue
					}
					digest := sha256.Sum256(match[1])
					expected["'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'"] = true
				}
			}
			for _, token := range strings.Fields(policy) {
				if !strings.HasPrefix(token, "'sha256-") {
					continue
				}
				token = strings.TrimSuffix(token, ";")
				if !expected[token] {
					t.Fatalf("response permits a script from another document: %s", target)
				}
				delete(expected, token)
			}
			if len(expected) != 0 {
				t.Fatal("document script is missing from CSP")
			}
			if strings.Contains(policy, "'unsafe-inline'") || strings.Contains(policy, "'unsafe-eval'") {
				t.Fatal("unsafe CSP")
			}
			var headers strings.Builder
			if err := response.Header().Write(&headers); err != nil {
				t.Fatal(err)
			}
			// APISIX uses the default 4 KiB upstream header buffer. Reserve
			// space for the status line, Date and transport response headers.
			if headers.Len()+256 > 4096 {
				t.Fatalf("response headers exceed the release gateway budget: %d bytes", headers.Len()+256)
			}
		})
	}
}

func TestHandlerServesBoundedClientViewQueriesWithoutSelectingContent(t *testing.T) {
	handler := web.NewHandler(content)
	for _, target := range []string{
		"/console/?sso=failed",
		"/console/?sso=logout",
		"/console/?sso=local-logout",
		"/console/?view=enterprises",
		"/console/?view=enterprises&action=create",
		"/console/?view=enterprises&id=acme",
		"/console/?id=acme&action=add&view=enterprises",
		"/console/?view=organization",
		"/console/?view=status",
		"/console/?view=grants",
		"/console/access/tenants/?action=create",
		"/console/access/tenants/?id=acme-main",
		"/console/access/settings/?section=personal-security",
		"/console/access/settings/?section=account-security",
		"/console/access/settings/?section=sign-in",
		"/console/?view=products",
		"/console/?view=products&item=keycloak",
		"/console/index.txt?service=devops&view=pipelines&_rsc=probe",
		"/console/?service=devops",
		"/console/?service=devops&view=pipelines",
		"/console/devops/?tab=project-repositories",
		"/console/?service=devops&tab=project-changes",
		"/console/?service=devops&view=environments",
		"/console/access/user-sso/?provider=oidc",
		"/console/access/user-sso/?provider=saml",
		"/console/access/user-sso/?provider=enterprise-saml",
		"/console/access/user-sso/index.txt?provider=saml&_rsc=probe",
		"/console/regions/?scope=ready",
		"/console/regions/__next.console.regions.__PAGE__.txt?scope=ready&_rsc=probe",
		"/console/catalog/?scope=available",
		"/console/quotas/?scope=available",
		"/console/installations/?scope=ready",
		"/console/installations/?scope=processing",
		"/console/products/mysql/instances/?scope=ready",
		"/console/products/mysql/quotas/?scope=available",
		"/console/resources/?scope=healthy&region=shanghai-b",
		"/console/operations/?state=RUNNING&q=failed%20deployment",
		"/console/devops/pipelines/?scope=succeeded&environment=Production%20A",
		"/console/observability/health/?scope=degraded",
		"/console/observability/alerts/?scope=firing",
		"/console/logs/search/?topic=system&region=shanghai-b",
		"/console/messages/?read=unread&category=alert&q=disk%20full",
		"/console/messages/?category=DEPLOYMENT_RESULT&read=read",
		"/console/messages/?tab=subscriptions",
		"/console/applications/?resource=application-member",
		"/console/applications/__next.console.applications.__PAGE__.txt?resource=application-member&_rsc=probe",
		"/console/access/?check=state.review",
		"/console/access/users/?state=passwordChangeRequired",
		"/console/access/users/index.txt?state=passwordChangeRequired&_rsc=cTS5kOzVIXrWOwrI",
		"/console/access/users/?state=enabled&association=direct&q=alice%20operator",
		"/console/access/users/?id=principal-member",
		"/console/access/users/?id=principal-member&tab=policies&scope=direct",
		"/console/access/groups/?id=group%2Fexample",
		"/console/access/groups/?id=group%2Fexample&tab=members",
		"/console/access/groups/?id=group%2Fexample&tab=policies&scope=deny",
		"/console/access/policies/?id=policy-reviewer",
		"/console/access/policies/?id=policy-reviewer&tab=usage",
		"/console/access/policies/?kind=custom",
		"/console/access/roles/?id=role-reviewer",
		"/console/access/roles/?id=role-reviewer&tab=permissions",
		"/console/access/roles/?id=role-reviewer&tab=policies&scope=deny",
		"/console/access/security-reports/?retention=expiringSoon",
		"/console/access/policy-configuration/?id=principal-member",
		"/console/access/create-policy/?method=visual",
		"/console/access/create-policy/?method=json",
		"/console/access/create-policy/?method=tags",
		"/console/access/create-policy/?method=features",
		"/console/access/users/?id=principal-member&tab=identity",
		"/console/access/users/?id=principal-member&tab=access",
		"/console/access/users/?id=principal-member&tab=policies",
		"/console/access/users/?id=principal-member&tab=groups",
		"/console/access/users/?id=principal-member&tab=security",
		"/console/access/users/?id=principal-member&tab=keys",
		"/console/access/users/__next.console.access.$d$view.__PAGE__.txt?id=principal-member&_rsc=probe",
		"/console/access/users/__next.console.access.$d$view.__PAGE__.txt?id=principal-member&tab=keys&_rsc=probe",
		// The static transport does not reinterpret presentation semantics.
		// Stale or route-irrelevant safe state reaches the same client, which
		// owns normalization and visible filter feedback.
		"/console/regions/?scope=retired-client-value",
		"/console/messages/?scope=ready",
		"/console/access/users/?method=visual",
	} {
		t.Run(target, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, target, nil)
			withQuery, withoutQuery := httptest.NewRecorder(), httptest.NewRecorder()
			handler.ServeHTTP(withQuery, request)
			handler.ServeHTTP(withoutQuery, httptest.NewRequest(http.MethodGet, request.URL.Path, nil))
			if withQuery.Code != http.StatusOK || withQuery.Body.String() != withoutQuery.Body.String() ||
				withQuery.Header().Get("Content-Security-Policy") != withoutQuery.Header().Get("Content-Security-Policy") {
				t.Fatalf("workspace query changed static content: status=%d", withQuery.Code)
			}
		})
	}
}

func TestHandlerRejectsAuthoritySelectorsAndAmbiguousWorkspaceQueries(t *testing.T) {
	handler := web.NewHandler(content)
	for _, target := range []string{
		"/console/?sso=unknown",
		"/console/?sso=logout&sso=failed",
		"/console/?sso=failed&redirect=https%3A%2F%2Fexample.org",
		"/console/?view=enterprises&view=status",
		"/console/?view=enterprises&id=one&id=two",
		"/console/?view=enterprises&action=add",
		"/console/?view=enterprises&action=create&id=one",
		"/console/?view=enterprises&id=other%2Fcompany",
		"/console/?view=enterprises&tenantId=other",
		"/console/?view=organization&accountId=other",
		"/console/?view=status&id=one",
		"/console/?view=grants&item=devops",
		"/console/?view=products&action=create",
		"/console/?action=create",
		"/console/?service=devops&view=grants",
		"/console/access/tenants/?action=create&id=one",
		"/console/access/tenants/?action=add",
		"/console/access/users/?action=create",
		"/console/access/settings/?section=other",
		"/console/access/settings/?section=sign-in&section=account-security",
		"/console/access/settings/?section=personal-security&accountId=other",
		"/console/access/users/?section=sign-in",
		"/console/?sso=failed&view=products",
		"/console/?item=keycloak",
		"/console/?view=products&item=keycloak&item=another",
		"/console/?view=products&item=keycloak%2Fother",
		"/console/?service=other",
		"/console/?service=devops&view=products",
		"/console/?service=devops&view=pipelines&view=environments",
		"/console/?service=devops&service=devops",
		"/console/?view=pipelines",
		"/console/?service=devops&item=devops",
		"/console/?service=devops&view=unknown",
		"/console/?service=devops&tab=projects&tab=compose",
		"/console/?service=devops&tab=..%2Faccess",
		"/console/?service=devops&tab=projects&item=another",
		"/console/?service=devops&tab=projects&view=unknown",
		"/console/?service=devops&view=environments&scope=ready",
		"/console/?service=devops&accountId=other",
		"/console/access/?service=devops",
		"/console/access/users/?sso=failed",
		"/console/access/users/?provider=oidc",
		"/console/access/user-sso/?provider=saml&accountId=other",
		"/console/access/user-sso/?provider=https%3A%2F%2Fexample.org",
		"/console/access/user-sso/?provider=saml&provider=oidc",
		"/console/regions/?scope=ready&scope=ready",
		"/console/messages/?read=unread&q=line%0Abreak",
		"/console/devops/pipelines/?environment=bad%0Avalue",
		"/console/regions/?region=two%20regions",
		"/console/applications/?resource=",
		"/console/applications/?resource=application-a&resource=application-b",
		"/console/access/users/?accountId=other",
		"/console/access/users/?id=member&tenantId=other",
		"/console/access/users/?id=member&authorization=secret",
		"/console/access/users/?id=member&resourceVersion=1",
		"/console/access/users/?id=a&id=b",
		"/console/access/users/?id=",
		"/console/access/users/?id=member&tab=",
		"/console/access/users/?id=member&tab=keys&tab=policies",
		"/console/access/users/?id=%GG",
		"/console/access/users/?id=%FF",
		"/console/access/users/?id=member%0A",
		"/console/access/users/?_rsc=probe",
		"/console/access/users/?id=" + strings.Repeat("a", 257),
		"/console/access/users/?unexpected=view",
		"/_next/static/missing.js?id=member",
		"/?scope=ready",
		"/console/access/users/?" + strings.Repeat("id=a&", 500),
	} {
		t.Run(target, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, target, nil))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("ambiguous query accepted: status=%d", response.Code)
			}
		})
	}
}

func TestHandlerRendersBrandedBadRequestForDocumentNavigation(t *testing.T) {
	handler := web.NewHandler(content)
	document := httptest.NewRecorder()
	handler.ServeHTTP(document, httptest.NewRequest(http.MethodGet, "/console/access/users/?accountId=other", nil))
	if document.Code != http.StatusBadRequest ||
		!strings.HasPrefix(document.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(document.Body.String(), "这个链接无法打开") ||
		!strings.Contains(document.Body.String(), "Matrix Cloud") ||
		strings.Contains(document.Body.String(), `"kind":"Problem"`) {
		t.Fatalf("browser bad request is not a branded document: status=%d headers=%v body=%s", document.Code, document.Header(), document.Body.String())
	}
	if policy := document.Header().Get("Content-Security-Policy"); strings.Contains(policy, "'unsafe-inline'") || !strings.Contains(policy, "style-src 'self'") {
		t.Fatalf("browser bad-request CSP is unsafe: %s", policy)
	}
	explicitDocument := httptest.NewRecorder()
	handler.ServeHTTP(explicitDocument, httptest.NewRequest(http.MethodGet, "/console/access/users/index.html?accountId=other", nil))
	if explicitDocument.Code != http.StatusBadRequest || !strings.HasPrefix(explicitDocument.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(explicitDocument.Body.String(), "这个链接无法打开") {
		t.Fatalf("explicit HTML bad request is not a branded document: status=%d headers=%v body=%s", explicitDocument.Code, explicitDocument.Header(), explicitDocument.Body.String())
	}
	stylesheet := httptest.NewRecorder()
	handler.ServeHTTP(stylesheet, httptest.NewRequest(http.MethodGet, "/_matrix/bad-request.css", nil))
	if stylesheet.Code != http.StatusOK || !strings.HasPrefix(stylesheet.Header().Get("Content-Type"), "text/css") || stylesheet.Body.Len() == 0 {
		t.Fatalf("browser bad-request stylesheet is unavailable: status=%d headers=%v", stylesheet.Code, stylesheet.Header())
	}

	segment := httptest.NewRecorder()
	handler.ServeHTTP(segment, httptest.NewRequest(http.MethodGet,
		"/console/access/users/index.txt?accountId=other&_rsc=probe", nil))
	if segment.Code != http.StatusBadRequest || segment.Header().Get("Content-Type") != "application/problem+json" ||
		!strings.Contains(segment.Body.String(), `"code":"INVALID_REQUEST"`) {
		t.Fatalf("invalid router segment did not retain the machine problem contract: status=%d headers=%v body=%s", segment.Code, segment.Header(), segment.Body.String())
	}
}

func TestBrandAssetsRemainAvailableOffline(t *testing.T) {
	handler := web.NewHandler(content)
	for path, mediaType := range map[string]string{
		"/brand/matrix-horizontal-cyan.svg": "image/svg+xml",
		"/brand/matrix-header-cyan.svg":     "image/svg+xml",
		"/brand/matrix-symbol-cyan.svg":     "image/svg+xml",
		"/favicon.svg":                      "image/svg+xml",
		"/favicon.ico":                      "image/x-icon",
		"/brand/apple-touch-icon.png":       "image/png",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), mediaType) {
			t.Fatalf("offline brand asset %s: status=%d type=%q", path, response.Code, response.Header().Get("Content-Type"))
		}
	}
}

func TestThemeFontAndLicenseRemainAvailableOffline(t *testing.T) {
	handler := web.NewHandler(content)
	font := httptest.NewRecorder()
	handler.ServeHTTP(font, httptest.NewRequest(http.MethodGet, "/fonts/InterVariable.woff2", nil))
	if font.Code != http.StatusOK || font.Header().Get("Content-Type") != "font/woff2" ||
		font.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(font.Body.String(), "wOF2") {
		t.Fatalf("offline font is unavailable or has an invalid response: status=%d headers=%v", font.Code, font.Header())
	}
	license := httptest.NewRecorder()
	handler.ServeHTTP(license, httptest.NewRequest(http.MethodGet, "/licenses/Inter-LICENSE.txt", nil))
	if license.Code != http.StatusOK || !strings.HasPrefix(license.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(license.Body.String(), "SIL OPEN FONT LICENSE Version 1.1") {
		t.Fatal("the bundled font must ship its offline license")
	}
}

func TestHandlerRejectsAmbiguousStaticRequestAndUnknownAsset(t *testing.T) {
	handler := web.NewHandler(content)
	query := httptest.NewRecorder()
	handler.ServeHTTP(query, httptest.NewRequest(http.MethodGet, "/?unexpected=true", nil))
	if query.Code != http.StatusBadRequest {
		t.Fatalf("unexpected query status=%d", query.Code)
	}
	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/_next/static/missing.js", nil))
	if missing.Code != http.StatusNotFound || !strings.HasPrefix(missing.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("missing asset status=%d headers=%v", missing.Code, missing.Header())
	}
}

func TestOAuthReturnIsIsolatedAndNeverEchoesCodes(t *testing.T) {
	for _, provider := range []string{"gitlab", "jira"} {
		t.Run(provider, func(t *testing.T) {
			w := httptest.NewRecorder()
			web.NewHandler(content).ServeHTTP(w, httptest.NewRequest("GET", "/console/"+provider+"-return/?state="+strings.Repeat("d", 64)+"&code=private-code-example", nil))
			body := w.Body.String()
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sha256-") || strings.Contains(body, "private-code-example") || strings.Contains(body, "<script src") || !strings.Contains(body, "history.replaceState") || !strings.Contains(body, "BroadcastChannel") || !strings.Contains(body, "matrix."+provider+".") || strings.Contains(body, "matrix.gitlab.") == strings.Contains(body, "matrix.jira.") {
				t.Fatal("OAuth return leaked, crossed providers or rendered the console")
			}
		})
	}
}
