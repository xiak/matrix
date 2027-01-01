package localmachine

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

const apisixTLSIntegrationImageEnvironment = "MATRIX_APISIX_TLS_TEST_IMAGE"

// TestAPISIXServesInstallationAuthenticatedEnrollmentTLS is an explicit real
// provider gate. Normal unit runs stay hermetic; a release gate supplies the
// already-pinned APISIX image identity from the offline bundle.
func TestAPISIXServesInstallationAuthenticatedEnrollmentTLS(t *testing.T) {
	image := os.Getenv(apisixTLSIntegrationImageEnvironment)
	if image == "" {
		t.Skipf("set %s to the pinned APISIX image identity", apisixTLSIntegrationImageEnvironment)
	}
	if err := paasv1.ValidateDigest("APISIX TLS integration image", image); err != nil {
		t.Fatalf("APISIX TLS integration image must be an immutable image identity: %v", err)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("APISIX TLS integration requires the Docker CLI")
	}
	for _, httpsProxy := range []bool{false, true} {
		t.Run(fmt.Sprintf("control-plane-https-proxy-%t", httpsProxy), func(t *testing.T) {
			assertAPISIXProductAndEnrollmentBoundaries(t, image, newControlPlaneInstallPlan(t), httpsProxy)
		})
		for _, selected := range []bool{false, true} {
			t.Run(fmt.Sprintf("devops-selected-%t-https-proxy-%t", selected, httpsProxy), func(t *testing.T) {
				if selected {
					assertAPISIXProductAndEnrollmentBoundaries(t, image, newDevOpsInstallPlan(t), httpsProxy)
				} else {
					assertAPISIXProductAndEnrollmentBoundaries(t, image, newInstallPlan(t), httpsProxy)
				}
			})
		}
	}
}

func assertAPISIXProductAndEnrollmentBoundaries(t *testing.T, image string, plan platformcommand.InstallPlan, httpsProxy bool) {
	t.Helper()
	withPaaS := plan.Bundle.Manifest.IncludesProduct(release.ProductApplicationPaaS)
	devopsSelected := plan.Bundle.Manifest.IncludesProduct(release.ProductDevOps)
	if httpsProxy {
		plan.Listener = "127.0.0.1"
		plan.NorthboundOrigin = "https://matrix.example.test:443"
	}
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage APISIX TLS integration installation: %v", err)
	}
	compiled, err := topology.Compile(plan.Bundle.Manifest, topology.Options{
		InstallationID: plan.InstallationID, Root: "/srv/matrix",
		Listener: plan.Listener, Port: plan.Port,
		NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatalf("compile APISIX TLS integration topology: %v", err)
	}
	if err := publishInstallationConfiguration(plan, plan.Bundle.Manifest, compiled); err != nil {
		t.Fatalf("publish APISIX TLS integration configuration: %v", err)
	}
	testID := fmt.Sprintf("%d-%x", os.Getpid(), uint64(time.Now().UnixNano()))
	networkName := "matrix-enrollment-test-" + testID
	createNetwork := exec.Command(
		"docker", "network", "create", "--label", "com.xiak.matrix.test=node-enrollment-tls", networkName,
	)
	if output, err := createNetwork.CombinedOutput(); err != nil {
		t.Fatalf("create APISIX TLS integration network: %v: %s", err, strings.TrimSpace(string(output)))
	}
	t.Cleanup(func() {
		remove := exec.Command("docker", "network", "rm", networkName)
		if output, err := remove.CombinedOutput(); err != nil && !bytes.Contains(output, []byte("not found")) {
			t.Errorf("remove APISIX TLS integration network: %v: %s", err, strings.TrimSpace(string(output)))
		}
	})

	upstreamConfig := filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(upstreamConfig, []byte(`worker_processes 1;
pid /tmp/matrix-paas-api.pid;
error_log /dev/stderr notice;
events { worker_connections 64; }
http {
  access_log /dev/stdout;
  server {
    listen 8080;
    location /api/devops/ { return 405; }
    location / {
      add_header X-Matrix-Test-Method $request_method always;
      add_header X-Matrix-Test-URI $uri always;
      add_header X-Matrix-Test-Observed-Peer $http_x_matrix_observed_peer always;
      add_header X-Matrix-Test-Transport-Scheme $http_x_matrix_transport_scheme always;
      add_header X-Matrix-Test-Authorization $http_authorization always;
      add_header X-Matrix-Test-Cookie $http_cookie always;
      add_header X-Matrix-Test-Idempotency-Key $http_idempotency_key always;
      add_header X-Matrix-Test-If-Match $http_if_match always;
      add_header X-Matrix-Test-Subject-Credential $http_matrix_subject_credential always;
      add_header X-Matrix-Test-Public-Origin $http_x_matrix_public_origin always;
      add_header X-Matrix-Test-TLS-Peer $http_x_matrix_tls_peer always;
      add_header X-Matrix-Test-Edge-Assertion $http_x_matrix_edge_assertion always;
      add_header X-Matrix-Test-Correlation-ID $http_matrix_correlation_id always;
      add_header X-Matrix-Test-Traceparent $http_traceparent always;
      add_header X-Matrix-Test-Tenant-ID $http_matrix_tenant_id always;
      add_header X-Matrix-Test-X-Tenant-ID $http_x_tenant_id always;
      add_header X-Matrix-Test-Organization-ID $http_matrix_organization_id always;
      add_header X-Matrix-Test-X-Organization-ID $http_x_organization_id always;
      add_header X-Matrix-Test-Gitea-Event $http_x_gitea_event always;
      add_header X-Matrix-Test-Gitea-Delivery $http_x_gitea_delivery always;
      add_header X-Matrix-Test-Gitea-Signature $http_x_gitea_signature always;
      add_header X-Matrix-Test-External-Origin $http_x_matrix_external_origin always;
      add_header X-Matrix-Test-External-Source-IP $http_x_matrix_external_source_ip always;
      add_header X-Matrix-Test-Forwarded $http_forwarded always;
      add_header X-Matrix-Test-Forwarded-Host $http_x_forwarded_host always;
      add_header X-Matrix-Test-CF-IP $http_cf_connecting_ip always;
      return 204;
    }
  }
}
	`), 0o600); err != nil {
		t.Fatalf("write APISIX TLS integration upstream configuration: %v", err)
	}
	upstreamName := "matrix-paas-api-test-" + testID
	t.Cleanup(func() { removeDockerTestContainer(t, upstreamName) })
	upstreamArgs := []string{
		"run", "--detach", "--name", upstreamName,
		"--label", "com.xiak.matrix.test=node-enrollment-tls",
		"--cpus", "1", "--memory", "512m", "--pids-limit", "256",
		"--user", "0:0",
		"--network", networkName, "--network-alias", "platform-api",
		"--network-alias", "matrix-ui",
		"--network-alias", "iam", "--network-alias", "audit",
		"--mount", "type=bind,source=" + upstreamConfig + ",target=/tmp/matrix-paas-api.conf,readonly",
	}
	if withPaaS {
		upstreamArgs = append(upstreamArgs, "--network-alias", "paas-api")
	}
	if devopsSelected {
		upstreamArgs = append(upstreamArgs, "--network-alias", "devops-api")
	}
	upstreamArgs = append(upstreamArgs, "--entrypoint", "/usr/local/openresty/bin/openresty", image,
		"-c", "/tmp/matrix-paas-api.conf", "-g", "daemon off;")
	startUpstream := exec.Command("docker", upstreamArgs...)
	if output, err := startUpstream.CombinedOutput(); err != nil {
		t.Fatalf("start APISIX TLS integration upstream: %v: %s", err, strings.TrimSpace(string(output)))
	}
	requireDockerTestContainerRunning(t, upstreamName)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve APISIX TLS integration port: %v", err)
	}
	hostPort := listener.Addr().(*net.TCPAddr).Port
	publicListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		listener.Close()
		t.Fatalf("reserve APISIX public API integration port: %v", err)
	}
	publicPort := publicListener.Addr().(*net.TCPAddr).Port
	if err := publicListener.Close(); err != nil {
		listener.Close()
		t.Fatalf("release APISIX public API integration port: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("release APISIX TLS integration port: %v", err)
	}
	containerName := "matrix-apisix-enrollment-test-" + testID
	t.Cleanup(func() { removeDockerTestContainer(t, containerName) })
	var runtime struct {
		Services map[string]struct {
			Environment map[string]string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(compiled.ComposeJSON, &runtime); err != nil {
		t.Fatal(err)
	}
	arguments := []string{
		"run", "--detach", "--name", containerName,
		"--label", "com.xiak.matrix.test=node-enrollment-tls",
		"--cpus", "1", "--memory", "512m", "--pids-limit", "256",
		"--user", "0:0",
		"--network", networkName,
		"--publish", "127.0.0.1:" + strconv.Itoa(publicPort) + ":9080/tcp",
	}
	for key, value := range runtime.Services["apisix"].Environment {
		arguments = append(arguments, "--env", key+"="+value)
	}
	if withPaaS {
		arguments = append(arguments, "--publish", "127.0.0.1:"+strconv.Itoa(hostPort)+":"+
			strconv.Itoa(int(topology.NodeEnrollmentIngressTargetPort))+"/tcp")
	}
	for _, mount := range []struct {
		source, target string
		readOnly       bool
	}{
		{layout.APISIXConfig, "/usr/local/apisix/conf/config.yaml", true},
		{layout.APISIXRoutes, "/usr/local/apisix/conf/apisix.yaml", true},
		{layout.APISIXUID, "/usr/local/apisix/conf/apisix.uid", true},
		{layout.APISIXNginx, "/usr/local/apisix/conf/nginx.conf", false},
		{layout.EnrollmentIngressCertificate, topology.NodeEnrollmentIngressCertificateTarget, true},
		{layout.EnrollmentIngressPrivateKey, topology.NodeEnrollmentIngressPrivateKeyTarget, true},
		{layout.AuditEdgeAssertion, "/run/matrix/audit-edge-assertion", true},
		{layout.PaaSEdgeAssertion, "/run/matrix/paas-edge-assertion", true},
	} {
		if !withPaaS && (mount.source == layout.EnrollmentIngressCertificate ||
			mount.source == layout.EnrollmentIngressPrivateKey || mount.source == layout.PaaSEdgeAssertion) {
			continue
		}
		source := filepath.Join(plan.Root, filepath.FromSlash(mount.source))
		declaration := "type=bind,source=" + source + ",target=" + mount.target
		if mount.readOnly {
			declaration += ",readonly"
		}
		arguments = append(arguments, "--mount", declaration)
	}
	arguments = append(arguments, image)
	start := exec.Command("docker", arguments...)
	if output, err := start.CombinedOutput(); err != nil {
		t.Fatalf("start APISIX TLS integration container: %v: %s", err, strings.TrimSpace(string(output)))
	}

	if !withPaaS {
		assertControlPlaneRoutes(t, containerName, "http://127.0.0.1:"+strconv.Itoa(publicPort), httpsProxy)
		return
	}

	issuerDER := readTestFile(t, plan.Root, layout.EnrollmentIssuerCertificate)
	defer clear(issuerDER)
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatalf("parse APISIX TLS integration issuer: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	serverName, err := paasv1.NodeEnrollmentIngressServerName(plan.InstallationID)
	if err != nil {
		t.Fatalf("derive APISIX TLS integration server name: %v", err)
	}
	baseURL := "https://127.0.0.1:" + strconv.Itoa(hostPort)
	security := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: serverName,
	}
	response := waitForAPISIXTLS(t, containerName, baseURL+"/ready", security.Clone())
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1024))
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(body, []byte("{\"status\":\"ready\"}\n")) ||
		response.TLS == nil || response.TLS.Version != tls.VersionTLS13 ||
		len(response.TLS.PeerCertificates) == 0 ||
		response.TLS.PeerCertificates[0].VerifyHostname(serverName) != nil {
		t.Fatalf("APISIX TLS readiness status=%d body=%q err=%v", response.StatusCode, body, err)
	}
	for _, action := range []string{"exchange", "recovery-challenge", "recover", "complete"} {
		bootstrap := waitForAPISIXEnrollmentBootstrap(t, containerName, baseURL, action, security.Clone())
		peer := net.ParseIP(bootstrap.Header.Get("X-Matrix-Test-Observed-Peer"))
		if bootstrap.StatusCode != http.StatusNoContent || peer == nil || !peer.IsPrivate() ||
			bootstrap.Header.Get("X-Matrix-Test-Transport-Scheme") != "https" {
			bootstrap.Body.Close()
			t.Fatalf(
				"APISIX enrollment %s TLS route status=%d peer=%q scheme=%q",
				action, bootstrap.StatusCode,
				bootstrap.Header.Get("X-Matrix-Test-Observed-Peer"),
				bootstrap.Header.Get("X-Matrix-Test-Transport-Scheme"),
			)
		}
		for _, header := range []string{
			"X-Matrix-Test-Authorization", "X-Matrix-Test-Cookie",
			"X-Matrix-Test-Idempotency-Key", "X-Matrix-Test-If-Match",
			"X-Matrix-Test-Subject-Credential", "X-Matrix-Test-Public-Origin",
			"X-Matrix-Test-TLS-Peer",
		} {
			if bootstrap.Header.Get(header) != "" {
				bootstrap.Body.Close()
				t.Fatalf("APISIX enrollment %s TLS route forwarded ambient authority %s", action, header)
			}
		}
		bootstrap.Body.Close()
	}
	client := newAPISIXTLSClient(security.Clone(), 5*time.Second)
	for _, route := range []string{"/api/iam/v1/ready", "/api/devops/v1/projects"} {
		denied, err := client.Get(baseURL + route)
		if err != nil {
			t.Fatalf("request APISIX enrollment TLS closed route: %v", err)
		}
		denied.Body.Close()
		if denied.StatusCode != http.StatusNotFound {
			t.Fatalf("APISIX enrollment TLS front admitted an unrelated route: %d", denied.StatusCode)
		}
	}
	publicEndpoint := "http://127.0.0.1:" + strconv.Itoa(publicPort)
	publicHost := ""
	if httpsProxy {
		publicHost = "matrix.example.test"
		assertAPISIXHTTPSProxyBoundary(t, publicEndpoint)
	}
	assertAPISIXDevOpsRoutes(t, publicEndpoint, publicHost, devopsSelected)
	if devopsSelected {
		assertOAuthCallbackLogs(t, containerName, publicEndpoint, publicHost)
	}
	oversized, err := http.NewRequest(
		http.MethodPost,
		baseURL+"/api/paas/v1/node-enrollments/node-enrollment-11111111111111111111111111111111/exchange",
		strings.NewReader(strings.Repeat("x", 64*1024+1)),
	)
	if err != nil {
		t.Fatal(err)
	}
	oversizedResponse, err := client.Do(oversized)
	if err != nil {
		t.Fatalf("request oversized APISIX enrollment exchange: %v", err)
	}
	oversizedResponse.Body.Close()
	if oversizedResponse.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("APISIX enrollment TLS front accepted oversized exchange: %d", oversizedResponse.StatusCode)
	}

	wrongName, err := paasv1.NodeEnrollmentIngressServerName("mxi-22222222222222222222222222222222")
	if err != nil {
		t.Fatal(err)
	}
	assertAPISIXTLSRejected(t, baseURL+"/ready", &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: wrongName,
	})
	assertAPISIXTLSRejected(t, baseURL+"/ready", &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		RootCAs: roots, ServerName: serverName,
	})
}

func assertControlPlaneRoutes(t *testing.T, containerName, endpoint string, httpsProxy bool) {
	t.Helper()
	ready := waitForAPISIXTLS(t, containerName, endpoint+"/ready", nil)
	ready.Body.Close()
	if ready.StatusCode != http.StatusOK {
		t.Fatalf("control-plane gateway readiness = %d", ready.StatusCode)
	}
	client := newAPISIXTLSClient(nil, 5*time.Second)
	for _, probe := range []struct {
		path, upstream string
	}{
		{"/api/iam/ready", "/ready"},
		{"/api/audit/ready", "/ready"},
		{"/api/platform/v1/installed-products", "/v1/installed-products"},
		{"/", "/"},
		{"/api/paas/v1/applications", ""},
		{"/api/managed-services/v1/offerings", ""},
		{"/api/devops/v1/projects", ""},
		{"/api/audit/v1/installation:verify", ""},
	} {
		request, err := http.NewRequest(http.MethodGet, endpoint+probe.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if httpsProxy {
			request.Host = "matrix.example.test"
		}
		request.Header.Set("Matrix-Subject-Credential", "forged-subject")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		want := http.StatusNoContent
		if probe.upstream == "" {
			want = http.StatusNotFound
		}
		if response.StatusCode != want || response.Header.Get("X-Matrix-Test-URI") != probe.upstream ||
			response.Header.Get("X-Matrix-Test-Subject-Credential") != "" {
			t.Fatalf("control-plane route %s: HTTP %d, upstream %q", probe.path, response.StatusCode, response.Header.Get("X-Matrix-Test-URI"))
		}
	}
}

func assertOAuthCallbackLogs(t *testing.T, container, endpoint, host string) {
	t.Helper()
	const path = "/console/gitlab-return/"
	const marker = "matrix-test-oauth-private"
	req, err := http.NewRequest(http.MethodGet, endpoint+path+"?code="+marker+"-code&state="+marker+"-state", nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	req.Header.Set("Referer", "https://example.test/"+marker+"-referrer")
	response, err := newAPISIXTLSClient(nil, 5*time.Second).Do(req)
	if err != nil {
		t.Fatal("OAuth callback unreachable")
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.Header.Get("X-Matrix-Test-URI") != path {
		t.Fatal("callback did not reach the console")
	}
	// This image flushes buffered access lines every three seconds.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		logs, err := exec.Command("docker", "logs", container).Output()
		if err != nil {
			t.Fatal("cannot verify gateway access log")
		}
		if bytes.Contains(logs, []byte(marker)) {
			t.Fatal("private OAuth callback information in access log")
		}
		if bytes.Contains(logs, []byte("GET "+path+" HTTP/")) {
			return
		}
		time.Sleep(350 * time.Millisecond)
	}
	t.Fatal("missing OAuth callback access line")
}

func assertAPISIXDevOpsRoutes(t *testing.T, endpoint, publicHost string, selected bool) {
	t.Helper()
	client := newAPISIXTLSClient(nil, 5*time.Second)
	for _, webhook := range []bool{false, true} {
		route := "/v1/projects"
		if webhook {
			route = "/v1/source-ingress/tenant-one/source-one"
		}
		request, err := http.NewRequest(http.MethodPost, endpoint+"/api/devops"+route, strings.NewReader(`{"fixture":true}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if publicHost != "" {
			request.Host = publicHost
		}
		for name, value := range map[string]string{
			"Authorization": "Bearer test-user", "Cookie": "test=cookie",
			"Idempotency-Key": "test-mutation", "If-Match": `"1"`,
			"Matrix-Correlation-ID": "test-correlation", "traceparent": "test-trace",
			"Matrix-Subject-Credential": "forged-subject", "X-Matrix-Edge-Assertion": "forged-edge",
			"X-Gitea-Event": "push", "X-Gitea-Delivery": "test-delivery", "X-Gitea-Signature": "test-signature",
		} {
			request.Header.Set(name, value)
		}
		if webhook {
			for _, name := range []string{"Matrix-Tenant-ID", "X-Tenant-ID", "Matrix-Organization-ID", "X-Organization-ID"} {
				request.Header.Set(name, "forged-authority")
			}
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("request selected product API: %v", err)
		}
		response.Body.Close()
		if !selected {
			if response.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("unselected DevOps reached its API upstream: status=%d", response.StatusCode)
			}
			continue
		}
		if response.StatusCode != http.StatusNoContent || response.Header.Get("X-Matrix-Test-URI") != route ||
			response.Header.Get("X-Matrix-Test-Method") != http.MethodPost {
			t.Fatalf("selected DevOps route failed: webhook=%t status=%d", webhook, response.StatusCode)
		}
		for _, suffix := range []string{"Subject-Credential", "Edge-Assertion", "Tenant-ID", "X-Tenant-ID", "Organization-ID", "X-Organization-ID"} {
			if response.Header.Get("X-Matrix-Test-"+suffix) != "" {
				t.Fatalf("DevOps route forwarded caller authority: webhook=%t header=%s", webhook, suffix)
			}
		}
		for suffix, want := range map[string]string{
			"Authorization": "Bearer test-user", "Cookie": "test=cookie", "Idempotency-Key": "test-mutation",
			"If-Match": `"1"`, "Correlation-ID": "test-correlation", "Traceparent": "test-trace",
		} {
			if webhook {
				want = ""
			}
			if response.Header.Get("X-Matrix-Test-"+suffix) != want {
				t.Fatalf("DevOps credential/workflow boundary failed: webhook=%t header=%s", webhook, suffix)
			}
		}
		for suffix, want := range map[string]string{"Gitea-Event": "push", "Gitea-Delivery": "test-delivery", "Gitea-Signature": "test-signature"} {
			if response.Header.Get("X-Matrix-Test-"+suffix) != want {
				t.Fatalf("DevOps route lost provider authentication: header=%s", suffix)
			}
		}
	}
}

func assertAPISIXHTTPSProxyBoundary(t *testing.T, endpoint string) {
	t.Helper()
	target, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{Proxy: nil}
	server := httptest.NewTLSServer(proxy)
	defer server.Close()
	defer proxy.Transport.(*http.Transport).CloseIdleConnections()
	// The gateway only transports a foreign IdP form to the protocol verifier.
	// Cookie-based IAM operations still require the console Origin.
	const callback = "/api/iam/v1/auth/federation/acme/saml/callback"
	for _, probe := range []struct {
		path, media, header string
		want                int
	}{
		{callback, "application/x-www-form-urlencoded", "", 204},
		{callback + "?other=1", "application/x-www-form-urlencoded", "", 403},
		{callback, "application/json", "", 403},
		{callback, "application/x-www-form-urlencoded", "Authorization", 403},
		{callback, "application/x-www-form-urlencoded", "Matrix-Browser-Transport", 403},
		{"/api/iam/v1/auth/federation/start", "application/x-www-form-urlencoded", "", 403},
		{"/api/iam/v1/auth/password", "application/x-www-form-urlencoded", "", 403},
	} {
		r, err := http.NewRequest(http.MethodPost, server.URL+probe.path, strings.NewReader("RelayState=state&SAMLResponse=untrusted"))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "matrix.example.test"
		r.Header.Set("Content-Type", probe.media)
		r.Header.Set("Origin", "https://idp.example.test")
		if probe.header != "" {
			r.Header.Set(probe.header, "cookie")
		}
		res, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != probe.want {
			t.Fatalf("foreign form %q %s: %d, expected %d", probe.path, probe.header, res.StatusCode, probe.want)
		}
	}
	for _, scenario := range []struct {
		name, host, origin, path string
		status                   int
	}{
		{"HTTPS API", "matrix.example.test", "https://matrix.example.test", "/api/paas/v1/applications", 204},
		{"explicit default port", "matrix.example.test:443", "https://matrix.example.test:443", "/api/audit/v1/events", 204},
		{"IAM login path", "matrix.example.test", "https://matrix.example.test", "/api/iam/v1/sessions", 204},
		{"foreign host", "attacker.invalid", "", "/api/paas/v1/applications", 421},
		{"foreign origin", "matrix.example.test", "https://attacker.invalid", "/api/paas/v1/applications", 403},
		{"plaintext origin", "matrix.example.test", "http://matrix.example.test", "/api/paas/v1/applications", 403},
		{"opaque origin", "matrix.example.test", "null", "/api/paas/v1/applications", 403},
		{"browser document", "matrix.example.test", "", "/", 204},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, server.URL+scenario.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Host = scenario.host
			if scenario.origin != "" {
				request.Header.Set("Origin", scenario.origin)
			}
			for name, value := range map[string]string{
				"Forwarded":       "for=198.51.100.9;host=attacker.invalid;proto=http",
				"X-Forwarded-For": "198.51.100.9", "X-Real-IP": "198.51.100.9",
				"X-Forwarded-Host": "attacker.invalid", "X-Forwarded-Proto": "http",
				"CF-Connecting-IP": "198.51.100.9", "X-Matrix-External-Origin": "http://attacker.invalid:80",
				"X-Matrix-External-Source-IP": "198.51.100.9", "X-Matrix-Edge-Assertion": "forged",
			} {
				request.Header.Set(name, value)
			}
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.TLS == nil || response.StatusCode != scenario.status {
				t.Fatalf("HTTPS proxy boundary status=%d, want %d", response.StatusCode, scenario.status)
			}
			if scenario.status != 204 {
				return
			}
			if response.Header.Get("Strict-Transport-Security") != "max-age=86400" {
				t.Fatal("HTTPS response lost HSTS")
			}
			if strings.HasPrefix(scenario.path, "/api/") && response.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("API response is cacheable")
			}
			for _, suffix := range []string{"Forwarded", "CF-IP"} {
				if response.Header.Get("X-Matrix-Test-"+suffix) != "" {
					t.Fatal("caller proxy metadata reached the product")
				}
			}
			if response.Header.Get("X-Matrix-Test-Forwarded-Host") == "attacker.invalid" {
				t.Fatal("caller forwarding host survived")
			}
			if strings.HasPrefix(scenario.path, "/api/paas/") || strings.HasPrefix(scenario.path, "/api/audit/") {
				if response.Header.Get("X-Matrix-Test-External-Origin") != "https://matrix.example.test:443" ||
					net.ParseIP(response.Header.Get("X-Matrix-Test-External-Source-IP")) == nil ||
					response.Header.Get("X-Matrix-Test-External-Source-IP") == "198.51.100.9" ||
					len(response.Header.Get("X-Matrix-Test-Edge-Assertion")) != 64 {
					t.Fatal("signed request boundary lost configured origin or trusted peer")
				}
			}
		})
	}
}

func removeDockerTestContainer(t *testing.T, name string) {
	t.Helper()
	remove := exec.Command("docker", "rm", "--force", name)
	if output, err := remove.CombinedOutput(); err != nil && !bytes.Contains(output, []byte("No such container")) {
		t.Errorf("remove Docker test container: %v: %s", err, strings.TrimSpace(string(output)))
	}
}

func requireDockerTestContainerRunning(t *testing.T, name string) {
	t.Helper()
	inspect := exec.Command("docker", "inspect", "--format", "{{.State.Running}}", name)
	output, err := inspect.CombinedOutput()
	if err == nil && strings.TrimSpace(string(output)) == "true" {
		return
	}
	logs := exec.Command("docker", "logs", "--tail", "100", name)
	logOutput, logsErr := logs.CombinedOutput()
	t.Fatalf(
		"Docker test container is not running: inspect error=%v state=%q logs error=%v logs=%s",
		err, strings.TrimSpace(string(output)), logsErr, strings.TrimSpace(string(logOutput)),
	)
}

func waitForAPISIXTLS(t *testing.T, containerName, endpoint string, security *tls.Config) *http.Response {
	t.Helper()
	client := newAPISIXTLSClient(security, 3*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		response, err := client.Get(endpoint)
		if err == nil {
			return response
		}
		if time.Now().After(deadline) {
			logs := exec.Command("docker", "logs", "--tail", "100", containerName)
			output, logsErr := logs.CombinedOutput()
			t.Fatalf("APISIX TLS endpoint did not become ready: %v; logs error=%v logs=%s", err, logsErr, strings.TrimSpace(string(output)))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitForAPISIXEnrollmentBootstrap(
	t *testing.T,
	containerName, baseURL, action string,
	security *tls.Config,
) *http.Response {
	t.Helper()
	client := newAPISIXTLSClient(security, 3*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for {
		request, err := http.NewRequest(
			http.MethodPost,
			baseURL+"/api/paas/v1/node-enrollments/node-enrollment-11111111111111111111111111111111/"+action,
			strings.NewReader(`{"credential":"test-only"}`),
		)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{
			"Authorization":             "Bearer ambient-authority",
			"Cookie":                    "ambient=cookie",
			"Idempotency-Key":           "ambient-idempotency",
			"If-Match":                  `"ambient-etag"`,
			"Matrix-Subject-Credential": "ambient-subject",
			"X-Matrix-Public-Origin":    "http://ambient.invalid",
			"X-Matrix-Observed-Peer":    "203.0.113.1",
			"X-Matrix-Transport-Scheme": "http",
			"X-Matrix-TLS-Peer":         "203.0.113.2",
		} {
			request.Header.Set(name, value)
		}
		response, requestErr := client.Do(request)
		if requestErr == nil && response.StatusCode == http.StatusNoContent {
			return response
		}
		if response != nil {
			response.Body.Close()
		}
		if time.Now().After(deadline) {
			logs := exec.Command("docker", "logs", "--tail", "100", containerName)
			output, logsErr := logs.CombinedOutput()
			t.Fatalf(
				"APISIX enrollment %s TLS route did not become ready: request error=%v; logs error=%v logs=%s",
				action, requestErr, logsErr, strings.TrimSpace(string(output)),
			)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func assertAPISIXTLSRejected(t *testing.T, endpoint string, security *tls.Config) {
	t.Helper()
	client := newAPISIXTLSClient(security, 5*time.Second)
	response, err := client.Get(endpoint)
	if response != nil {
		response.Body.Close()
	}
	if err == nil {
		t.Fatal("APISIX accepted a rejected enrollment TLS identity or protocol")
	}
}

func newAPISIXTLSClient(security *tls.Config, timeout time.Duration) *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy: nil, TLSClientConfig: security, DisableKeepAlives: true,
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second,
	}, Timeout: timeout}
}
