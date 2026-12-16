package main

import (
	installationv1 "github.com/xiak/matrix/api/installation/v1"
	"github.com/xiak/matrix/app/service/installation/internal/productdiscovery"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiak/matrix/app/service/installation/internal/releasetest"
	"github.com/xiak/matrix/app/service/installation/release"
)

func TestControlPlaneNeedsNoProductEndpoint(t *testing.T) {
	fixture, err := releasetest.WriteControlPlane(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(t.TempDir(), "platform-iam-credential")
	if err := os.WriteFile(credential, []byte("platform-service-credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{
		"MATRIX_BROWSER_ORIGIN":  "https://matrix.example.test:443",
		listenAddressEnvironment: "127.0.0.1:8080", iamEndpointEnvironment: "http://iam:8080",
		iamCredentialFileEnvironment: credential, installationIDEnvironment: "mxi-0123456789abcdef0123456789abcdef",
		releaseIDEnvironment:            fixture.Manifest.Release.ID,
		releaseManifestFileEnvironment:  filepath.Join(fixture.Root, release.ManifestFilename),
		releaseSignatureFileEnvironment: filepath.Join(fixture.Root, release.SignatureFilename),
		releaseTrustFileEnvironment:     fixture.TrustPath,
	}
	config, err := loadConfiguration(func(name string) string { return values[name] })
	if err != nil {
		t.Fatal(err)
	}
	handler, err := buildHandler(config)
	if err != nil || handler == nil {
		t.Fatalf("control-plane handler = %T / %v", handler, err)
	}
	for _, tc := range []struct {
		origin string
		want   int
	}{
		{"https://matrix.example.test", http.StatusUnauthorized},
		{"https://other.example.test", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/installed-products", nil)
		req.Header.Set("Matrix-Browser-Transport", "cookie")
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Authorization", "MatrixSession mxb1.s.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("browser request without bound cookie from %s: %d", tc.origin, rec.Code)
		}
	}
	config.paasEndpoint = "http://paas-api:8080"
	if _, err := buildHandler(config); err == nil {
		t.Fatal("unsigned product endpoint enabled on control plane")
	}
}

func TestBuildHandlerAuthenticatesExactRelease(t *testing.T) {
	fixture, err := releasetest.Write(t.TempDir())
	if err != nil {
		t.Fatalf("write signed release fixture: %v", err)
	}
	credentialFile := filepath.Join(t.TempDir(), "platform-iam-credential")
	if err := os.WriteFile(credentialFile, []byte("platform-service-credential"), 0o600); err != nil {
		t.Fatalf("write platform credential: %v", err)
	}
	config := configuration{
		listenAddress:        "127.0.0.1:8080",
		iamEndpoint:          "http://iam:8080",
		iamCredentialFile:    credentialFile,
		installationID:       "mxi-0123456789abcdef0123456789abcdef",
		releaseID:            fixture.Manifest.Release.ID,
		releaseManifestFile:  filepath.Join(fixture.Root, release.ManifestFilename),
		releaseSignatureFile: filepath.Join(fixture.Root, release.SignatureFilename),
		releaseTrustFile:     fixture.TrustPath,
		paasEndpoint:         "http://paas-api:8080",
	}
	if handler, err := buildHandler(config); err != nil || handler == nil {
		t.Fatalf("build authenticated product-discovery handler = %T / %v", handler, err)
	}

	config.releaseID = "matrix-v0.2.0-0123456789ab"
	if _, err := buildHandler(config); err == nil {
		t.Fatal("configured release identity different from signed manifest was accepted")
	}
}

func TestBuildHandlerBindsDevOpsReadinessToSignedInventory(t *testing.T) {
	fixture, err := releasetest.WriteDevOps(t.TempDir())
	if err != nil {
		t.Fatalf("write signed DevOps release fixture: %v", err)
	}
	credentialFile := filepath.Join(t.TempDir(), "platform-iam-credential")
	if err := os.WriteFile(credentialFile, []byte("platform-service-credential"), 0o600); err != nil {
		t.Fatalf("write platform credential: %v", err)
	}
	config := configuration{
		listenAddress: "127.0.0.1:8080", iamEndpoint: "http://iam:8080",
		iamCredentialFile:    credentialFile,
		installationID:       "mxi-0123456789abcdef0123456789abcdef",
		releaseID:            fixture.Manifest.Release.ID,
		releaseManifestFile:  filepath.Join(fixture.Root, release.ManifestFilename),
		releaseSignatureFile: filepath.Join(fixture.Root, release.SignatureFilename),
		releaseTrustFile:     fixture.TrustPath, paasEndpoint: "http://paas-api:8080",
	}
	if _, err := buildHandler(config); err == nil {
		t.Fatal("signed DevOps inventory was accepted without its readiness endpoint")
	}
	config.devopsEndpoint = "http://devops-api:8080"
	if handler, err := buildHandler(config); err != nil || handler == nil {
		t.Fatalf("build DevOps product-discovery handler = %T / %v", handler, err)
	}
}

func TestBuildHandlerRejectsTamperedManifestAndInvalidConfiguration(t *testing.T) {
	fixture, err := releasetest.Write(t.TempDir())
	if err != nil {
		t.Fatalf("write signed release fixture: %v", err)
	}
	manifestPath := filepath.Join(fixture.Root, release.ManifestFilename)
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read signed release fixture: %v", err)
	}
	manifest[len(manifest)-2] ^= 1
	if err := os.WriteFile(manifestPath, manifest, 0o600); err != nil {
		t.Fatalf("tamper signed release fixture: %v", err)
	}
	credentialFile := filepath.Join(t.TempDir(), "platform-iam-credential")
	if err := os.WriteFile(credentialFile, []byte("platform-service-credential"), 0o600); err != nil {
		t.Fatalf("write platform credential: %v", err)
	}
	config := configuration{
		listenAddress:        "127.0.0.1:8080",
		iamEndpoint:          "http://iam:8080",
		iamCredentialFile:    credentialFile,
		installationID:       "mxi-0123456789abcdef0123456789abcdef",
		releaseID:            fixture.Manifest.Release.ID,
		releaseManifestFile:  manifestPath,
		releaseSignatureFile: filepath.Join(fixture.Root, release.SignatureFilename),
		releaseTrustFile:     fixture.TrustPath,
		paasEndpoint:         "http://paas-api:8080",
	}
	if _, err := buildHandler(config); err == nil {
		t.Fatal("tampered release manifest was accepted")
	}

	lookup := func(name string) string {
		if name == installationIDEnvironment {
			return "caller-selected-installation"
		}
		return "configured"
	}
	if _, err := loadConfiguration(lookup); err == nil {
		t.Fatal("invalid installation or relative process files were accepted")
	}
	if _, err := loadConfiguration(nil); err == nil {
		t.Fatal("missing process configuration source was accepted")
	}
}

func TestServiceDirectoryReflectsAtomicAdmissionsWithoutRebuildingHandler(t *testing.T) {
	root := t.TempDir()
	key := []byte(strings.Repeat("a", 64))
	list := serviceDirectory(root, "installation-a", key)
	if services, err := list(); err != nil || len(services) != 0 {
		t.Fatal("cold directory", err)
	}
	current := productdiscovery.Directory{Generation: 1, Services: []installationv1.InstalledService{{ID: "redis", Version: "v1.3.0"}}}
	publish := func(id string, corrupt bool) {
		raw, err := current.Seal(id, key)
		if err != nil {
			t.Fatal(err)
		}
		if corrupt {
			raw[len(raw)-1] ^= 1
		}
		if err := os.WriteFile(filepath.Join(root, "current.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	publish("installation-a", false)
	if items, err := list(); err != nil || len(items) != 1 || items[0] != current.Services[0] {
		t.Fatal("live directory", err)
	}
	publish("installation-b", false)
	if _, err := list(); err == nil {
		t.Fatal("another installation supplied services")
	}
	publish("installation-a", true)
	if _, err := list(); err == nil {
		t.Fatal("corrupt admission accepted")
	}
	current.Fenced = true
	publish("installation-a", false)
	if _, err := list(); err == nil {
		t.Fatal("traffic allowed while pending")
	}
	current.Fenced = false
	current.Services[0].SalesClosed = true
	publish("installation-a", false)
	if items, err := list(); err != nil || !items[0].SalesClosed {
		t.Fatal("sales closure not discovered")
	}
}
