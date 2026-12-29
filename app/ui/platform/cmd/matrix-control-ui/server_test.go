package main

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xiak/matrix/app/ui/platform/internal/web"
)

func TestControlPlaneRoutes(t *testing.T) {
	handler := web.NewHandler(content)
	for _, path := range []string{
		"/", "/console/", "/console/access/", "/console/access/users/", "/console/audit/",
		"/console/messages/", "/console/messages/?category=ACCOUNT_ACCESS&read=unread",
		"/console/messages/?tab=subscriptions",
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
		"/console/?service=devops",
		"/console/?service=devops&view=pipelines",
		"/console/?service=devops&view=environments",
		"/console/?service=devops&tab=projects",
		"/console/?service=devops&view=pipelines&tab=task-market",
		"/console/access/user-sso/?provider=oidc",
		"/console/access/user-sso/?provider=saml",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Matrix Control Plane") ||
			response.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("missing protected page at %s: %d", path, response.Code)
		}
	}
	for _, path := range []string{"/console/catalog/", "/console/applications/", "/console/devops/", "/console/products/mysql/", "/console/quotas/", "/console/regions/", "/console/logs/"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("unexpected route at %s: %d", path, response.Code)
		}
	}
}

func TestControlPlaneDoesNotShipTenantClients(t *testing.T) {
	seenDiscovery := false
	err := fs.WalkDir(content, "assets", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".js") {
			return err
		}
		body, err := content.ReadFile(name)
		if err != nil {
			return err
		}
		script := string(body)
		seenDiscovery = seenDiscovery || strings.Contains(script, "/api/platform/v1/installed-products")
		for _, route := range []string{"/api/paas/", "/api/devops/", "/console/products/", "/console/catalog/", "/console/applications/", "/console/devops/"} {
			if strings.Contains(script, route) {
				t.Errorf("control-plane scripts contain a tenant route %q", route)
			}
		}
		return nil
	})
	if err != nil || !seenDiscovery {
		t.Fatalf("discovery client absent or unreadable: %v", err)
	}
}
