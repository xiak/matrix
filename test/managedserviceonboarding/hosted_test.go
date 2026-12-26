package managedserviceonboarding

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managed "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/app/adapter/managedservice/localgitea"
	"github.com/xiak/matrix/app/adapter/managedservice/localkeycloak"
	"github.com/xiak/matrix/app/adapter/managedservice/localzot"
)

type hostedInstance struct {
	config   InstallationConfig
	provider adapter.Provisioner
	project  compose.RuntimeProject
	result   adapter.ProvisionResult
	client   *http.Client
}

func (h *hostedInstance) ensure(t *testing.T, ctx context.Context) {
	t.Helper()
	result, err := h.provider.Ensure(ctx, h.config.Request)
	if err != nil || adapter.ValidateProvisionResult(result) != nil {
		t.Fatalf("ensure %s: %v", h.config.Request.OfferingID, err)
	}
	if h.result.Endpoint != "" && h.result != result {
		t.Fatal("replay changed endpoint or credential")
	}
	h.result = result
}

func (h *hostedInstance) delete(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := h.provider.Delete(ctx, deletionFor(h.config.Request)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(h.project.Directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("service data or credential retained after termination")
	}
}

func (h *hostedInstance) recover(t *testing.T, ctx context.Context) {
	t.Helper()
	// Take a cold copy, prove termination, then restore to the same protected
	// installation identity. The old writer must be absent before reactivation.
	if err := h.config.Runtime.Stop(ctx, h.project); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "cold")
	if err := exec.CommandContext(ctx, "cp", "-a", h.project.Directory, snapshot).Run(); err != nil {
		t.Fatal(err)
	}
	h.delete(t, ctx)
	if err := exec.CommandContext(ctx, "cp", "-a", snapshot, h.project.Directory).Run(); err != nil {
		t.Fatal(err)
	}
	h.ensure(t, ctx)
}

func (h *hostedInstance) request(t *testing.T, ctx context.Context, user, credential, method, path, media string, body []byte, want ...int) []byte {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, method, h.result.Endpoint+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		r.SetBasicAuth(user, credential)
	}
	if media != "" {
		r.Header.Set("Content-Type", media)
	}
	resp, err := h.client.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range want {
		if resp.StatusCode == status {
			return raw
		}
	}
	t.Fatalf("%s %s returned %d, expected %v", method, path, resp.StatusCode, want)
	return nil
}

func (h *hostedInstance) password(t *testing.T, file string) string {
	t.Helper()
	secret, err := localcontainer.ReadProtectedSecret(filepath.Join(h.project.Directory, file))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	return string(secret)
}

func startHosted(t *testing.T, ctx context.Context, c InstallationConfig, p adapter.Provisioner) *hostedInstance {
	t.Helper()
	h := &hostedInstance{config: c, provider: p, project: projectFor(c)}
	clean := true
	registerCleanup(t, p, c.Request, &clean)
	if err := p.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Runtime.(*lostResponseRuntime); ok && r.loseNextApply {
		if _, err := p.Ensure(ctx, c.Request); err == nil || !r.lost {
			t.Fatalf("expected lost apply response for %s: %v", h.project.Name, err)
		}
	}
	h.ensure(t, ctx)
	h.ensure(t, ctx)
	ca, err := os.ReadFile(filepath.Join(h.project.Directory, "server.crt"))
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatal("missing installation certificate")
	}
	h.client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}
	t.Cleanup(h.client.CloseIdleConnections)
	return h
}

func TestKeycloakRuntime(t *testing.T) {
	image := os.Getenv("MATRIX_KEYCLOAK_IMAGE_ID")
	if image == "" {
		t.Skip("requires pinned Keycloak, private PostgreSQL and product endpoint images")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	root := filepath.Join(t.TempDir(), "managed-keycloak")
	install := func() *hostedInstance {
		c := InstallationConfig{Root: root, ImageID: image, EndpointImageID: os.Getenv("MATRIX_PRODUCT_ENDPOINT_IMAGE_ID"), Runtime: &lostResponseRuntime{LocalRuntime: compose.NewLocalRuntime(), loseNextApply: true}, Request: requestFor("keycloak")}
		c.Request.TenantID = fmt.Sprintf("identity-%d", time.Now().UnixNano())
		p, err := localkeycloak.New(localkeycloak.Config{Root: root, ImageID: image, EndpointImageID: c.EndpointImageID, StoreImageID: os.Getenv("MATRIX_KEYCLOAK_STORE_IMAGE_ID"), Runtime: c.Runtime})
		if err != nil {
			t.Fatal(err)
		}
		return startHosted(t, ctx, c, p)
	}
	a, b := install(), install()
	inspect := func(h *hostedInstance) string {
		raw := h.request(t, ctx, "", "", "GET", "/realms/master/.well-known/openid-configuration", "", nil, 200)
		var d struct {
			Issuer string
			JWKS   string `json:"jwks_uri"`
		}
		if json.Unmarshal(raw, &d) != nil || d.Issuer != h.result.Endpoint+"/realms/master" || d.JWKS != d.Issuer+"/protocol/openid-connect/certs" {
			t.Fatal("incorrect issuer or key location")
		}
		metadata := h.request(t, ctx, "", "", "GET", "/realms/master/protocol/saml/descriptor", "", nil, 200)
		if !bytes.Contains(metadata, []byte(d.Issuer+"/protocol/saml")) {
			t.Fatal("missing SAML endpoint")
		}
		var keys struct {
			Keys []struct {
				Kid string
				Alg string
			}
		}
		raw = h.request(t, ctx, "", "", "GET", "/realms/master/protocol/openid-connect/certs", "", nil, 200)
		if json.Unmarshal(raw, &keys) != nil {
			t.Fatal("invalid signing key inventory")
		}
		for _, k := range keys.Keys {
			if k.Alg == "RS256" && k.Kid != "" {
				return k.Kid
			}
		}
		t.Fatal("missing realm signing key")
		return ""
	}
	authenticate := func(h *hostedInstance, password string, want int) {
		form := url.Values{"client_id": {"admin-cli"}, "grant_type": {"password"}, "username": {"matrix_bootstrap"}, "password": {password}}
		response := h.request(t, ctx, "", "", "POST", "/realms/master/protocol/openid-connect/token", "application/x-www-form-urlencoded", []byte(form.Encode()), want)
		defer clear(response)
		var token struct {
			Error       string `json:"error"`
			AccessToken string `json:"access_token"`
		}
		if json.Unmarshal(response, &token) != nil || (want == 200) != (token.AccessToken != "") || (want != 200 && token.Error != "invalid_grant") {
			t.Fatal("unexpected bootstrap login result")
		}
	}
	first, second := inspect(a), inspect(b)
	if first == second || a.result.Endpoint == b.result.Endpoint {
		t.Fatal("different tenants share a realm")
	}
	password := a.password(t, "bootstrap-password")
	authenticate(a, password, 200)
	authenticate(b, password, http.StatusBadRequest)
	a.recover(t, ctx)
	if inspect(a) != first {
		t.Fatal("restored realm lost its signing keys")
	}
	authenticate(a, password, 200)
	a.delete(t, ctx)
	if inspect(b) != second {
		t.Fatal("independent deletion changed the other tenant")
	}
	b.delete(t, ctx)
}

func TestGiteaRuntime(t *testing.T) {
	image := os.Getenv("MATRIX_GITEA_IMAGE_ID")
	if image == "" {
		t.Skip("requires pinned Gitea and product endpoint images")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	root := t.TempDir()
	newSpace := func(n int) *hostedInstance {
		c := InstallationConfig{Root: filepath.Join(root, "managed-gitea"), ImageID: image, EndpointImageID: os.Getenv("MATRIX_PRODUCT_ENDPOINT_IMAGE_ID"), Runtime: &lostResponseRuntime{LocalRuntime: compose.NewLocalRuntime(), loseNextApply: n == 1}, Request: adapter.ProvisionRequest{
			TenantID: fmt.Sprintf("git-%d-%d", time.Now().UnixNano(), n), InstallationID: "private-repositories", OperationID: "create-repository-space", OfferingID: managed.GiteaOfferingID, EngineVersion: localgitea.Version, RegionID: "local-primary",
			QuotaShape: managed.QuotaShape{ID: "gitea-small", DisplayName: "开发型", CPUMillicores: 1000, MemoryMiB: 1024, StorageGiB: 10},
		}}
		p, err := localgitea.New(localgitea.Config{Root: c.Root, ImageID: c.ImageID, EndpointImageID: c.EndpointImageID, Runtime: c.Runtime})
		if err != nil {
			t.Fatal(err)
		}
		return startHosted(t, ctx, c, p)
	}
	a := newSpace(1)
	owner := "matrix_owner"
	pass := a.password(t, "gitea-password")
	api := func(method, path, body string, code ...int) []byte {
		return a.request(t, ctx, owner, pass, method, "/api/v1"+path, "application/json", []byte(body), code...)
	}
	api("GET", "/user", "", 200)
	api("POST", "/user/repos", `{"name":"orders","private":true,"default_branch":"main","auto_init":true}`, 201)
	const repo = "/repos/matrix_owner/orders"
	reviewer := "matrix_reviewer"
	reviewPassword := rand.Text() + "!1aA"
	createReviewer, _ := json.Marshal(map[string]any{"username": reviewer, "password": reviewPassword, "email": "reviewer@matrix.invalid", "must_change_password": false})
	a.request(t, ctx, "matrix_operator", a.password(t, "gitea-admin"), "POST", "/api/v1/admin/users", "application/json", createReviewer, 201)
	api("PUT", repo+"/collaborators/"+reviewer, `{"permission":"write"}`, 204)
	api("POST", repo+"/branch_protections", `{"rule_name":"main","enable_push":false,"required_approvals":1,"dismiss_stale_approvals":true}`, 201)
	work := t.TempDir()
	ask := filepath.Join(work, "credentials")
	if err := os.WriteFile(ask, []byte("#!/bin/sh\ncat \"$MATRIX_GIT_PASSWORD_FILE\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + work, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=" + ask, "GIT_SSL_CAINFO=" + filepath.Join(a.project.Directory, "server.crt"), "MATRIX_GIT_PASSWORD_FILE=" + filepath.Join(a.project.Directory, "gitea-password")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s failed: %v %.400s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	origin := strings.Replace(a.result.Endpoint, "https://", "https://matrix_owner@", 1) + "/matrix_owner/orders.git"
	git(work, "clone", origin, "orders")
	orders := filepath.Join(work, "orders")
	git(orders, "switch", "-c", "feat/total")
	if err := os.WriteFile(filepath.Join(orders, "total.go"), []byte("package orders\nfunc Total(unit, count int) int { return unit * count }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git(orders, "add", "total.go")
	git(orders, "-c", "user.name=Matrix Acceptance", "-c", "user.email=owner@matrix.invalid", "commit", "-m", "Compute the order total")
	head := git(orders, "rev-parse", "HEAD")
	git(orders, "push", "origin", "feat/total")
	api("POST", repo+"/pulls", `{"title":"Order total","base":"main","head":"feat/total"}`, 201)
	merge := fmt.Sprintf(`{"Do":"merge","head_commit_id":"%s"}`, head)
	// A transient mergeability calculation can return the same HTTP status
	// as an enforced review rule. Only the latter proves the protected branch.
	for attempt := 0; ; attempt++ {
		var rejection struct {
			Message string `json:"message"`
		}
		response := api("POST", repo+"/pulls/1/merge", merge, 403, 405, 409)
		if json.Unmarshal(response, &rejection) != nil {
			t.Fatal("invalid merge rejection")
		}
		if rejection.Message == "Does not have enough approvals" {
			break
		}
		if rejection.Message != "Please try again later" || attempt >= 14 {
			t.Fatal("missing approval did not block the merge")
		}
		time.Sleep(time.Second)
	}
	review := fmt.Sprintf(`{"event":"APPROVED","body":"Checked the total","commit_id":"%s"}`, head)
	a.request(t, ctx, reviewer, reviewPassword, "POST", "/api/v1"+repo+"/pulls/1/reviews", "application/json", []byte(review), 200, 201)
	api("POST", repo+"/pulls/1/merge", merge, 200, 204)
	api("DELETE", repo+"/collaborators/"+reviewer, "", 204)
	check := func() {
		t.Helper()
		a.request(t, ctx, reviewer, reviewPassword, "GET", "/api/v1"+repo, "", nil, 403, 404)
		a.request(t, ctx, "", "", "GET", "/api/v1"+repo, "", nil, 401, 403, 404)
		var mr struct {
			Merged bool `json:"merged"`
		}
		if json.Unmarshal(api("GET", repo+"/pulls/1", "", 200), &mr) != nil || !mr.Merged {
			t.Fatal("merge receipt unavailable")
		}
		var protections struct {
			Required int `json:"required_approvals"`
		}
		if json.Unmarshal(api("GET", repo+"/branch_protections/main", "", 200), &protections) != nil || protections.Required != 1 {
			t.Fatal("branch protection lost")
		}
		if !bytes.Contains(api("GET", repo+"/pulls/1/reviews", "", 200), []byte("APPROVED")) {
			t.Fatal("review lost")
		}
		git(orders, "fetch", "origin", "main")
		git(orders, "merge-base", "--is-ancestor", head, "FETCH_HEAD")
		if !strings.Contains(git(orders, "show", "FETCH_HEAD:total.go"), "return unit * count") {
			t.Fatal("wrong repository content")
		}
	}
	check()
	b := newSpace(2)
	peer := b.password(t, "gitea-password")
	b.request(t, ctx, owner, pass, "GET", "/api/v1/user", "", nil, 401)
	b.request(t, ctx, owner, peer, "GET", "/api/v1/repos/matrix_owner/orders", "", nil, 404)
	a.recover(t, ctx)
	check()
	a.delete(t, ctx)
	b.request(t, ctx, owner, peer, "GET", "/api/v1/user", "", nil, 200)
	b.delete(t, ctx)
}

func TestZotRuntime(t *testing.T) {
	image := os.Getenv("MATRIX_ZOT_IMAGE_ID")
	if image == "" {
		t.Skip("requires pinned Zot and product endpoint images")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	root := t.TempDir()
	space := func(n int) *hostedInstance {
		c := InstallationConfig{Root: filepath.Join(root, "managed-zot"), ImageID: image, EndpointImageID: os.Getenv("MATRIX_PRODUCT_ENDPOINT_IMAGE_ID"), Runtime: &lostResponseRuntime{LocalRuntime: compose.NewLocalRuntime(), loseNextApply: n == 1}, Request: requestFor("zot")}
		c.Request.TenantID = fmt.Sprintf("registry-%d-%d", time.Now().UnixNano(), n)
		p, err := localzot.New(localzot.Config{Root: c.Root, ImageID: c.ImageID, EndpointImageID: c.EndpointImageID, Runtime: c.Runtime})
		if err != nil {
			t.Fatal(err)
		}
		return startHosted(t, ctx, c, p)
	}
	a := space(1)
	publisher := a.password(t, "zot-password")
	reader := a.password(t, "zot-reader")
	if err := VerifyRegistry(ctx, a.client, a.result.Endpoint, localzot.Publisher, []byte(publisher), false); err != nil {
		t.Fatal(err)
	}
	const write = "/v2/team/orders/blobs/uploads/"
	a.request(t, ctx, localzot.Reader, reader, "POST", write, "", nil, 401, 403)
	a.request(t, ctx, localzot.Publisher, publisher, "POST", "/v2/other/orders/blobs/uploads/", "", nil, 401, 403)
	a.request(t, ctx, "", "", "GET", "/v2/team/orders/tags/list", "", nil, 401, 403)
	a.request(t, ctx, localzot.Publisher, publisher, "DELETE", "/v2/team/orders/manifests/stable", "", nil, 405)
	b := space(2)
	b.request(t, ctx, localzot.Publisher, publisher, "POST", write, "", nil, 401, 403)
	b.request(t, ctx, localzot.Reader, b.password(t, "zot-reader"), "GET", "/v2/team/orders/tags/list", "", nil, 404)
	a.recover(t, ctx)
	a.competeForSpace(t, ctx, publisher)
	if err := VerifyRegistry(ctx, a.client, a.result.Endpoint, localzot.Reader, []byte(reader), true); err != nil {
		t.Fatal(err)
	}
	a.delete(t, ctx)
	if err := VerifyRegistry(ctx, b.client, b.result.Endpoint, localzot.Publisher, []byte(b.password(t, "zot-password")), false); err != nil {
		t.Fatal(err)
	}
	b.delete(t, ctx)
}

func (h *hostedInstance) competeForSpace(t *testing.T, ctx context.Context, publisher string) {
	t.Helper()
	const uploads = "/v2/team/orders/blobs/uploads/"
	var commits []*http.Request
	for n := byte(1); n <= 2; n++ {
		start, err := http.NewRequestWithContext(ctx, "POST", h.result.Endpoint+uploads, nil)
		if err != nil {
			t.Fatal(err)
		}
		start.SetBasicAuth(localzot.Publisher, publisher)
		r, err := h.client.Do(start)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		u, err := url.Parse(r.Header.Get("Location"))
		if err != nil || r.StatusCode != 202 || u.IsAbs() || u.Host != "" || !strings.HasPrefix(u.Path, uploads) {
			t.Fatal("invalid upload ticket")
		}
		body := bytes.Repeat([]byte{n}, 768<<10)
		q := u.Query()
		q.Set("digest", fmt.Sprintf("sha256:%x", sha256.Sum256(body)))
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, "PUT", h.result.Endpoint+u.RequestURI(), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.SetBasicAuth(localzot.Publisher, publisher)
		commits = append(commits, req)
	}
	// Leave one MiB of logical space in this disposable store. A sparse
	// file exercises the real limit without writing ten GiB to the runner.
	store := filepath.Join(h.project.Directory, "data")
	available := int64(h.config.Request.QuotaShape.StorageGiB) << 30
	if err := filepath.Walk(store, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			available -= info.Size()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(store, ".quota-probe"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(available - (1 << 20))
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal("could not reserve test space")
	}
	results := make(chan int, len(commits))
	for _, req := range commits {
		go func() {
			r, err := h.client.Do(req)
			if err != nil {
				results <- 0
				return
			}
			r.Body.Close()
			results <- r.StatusCode
		}()
	}
	a, b := <-results, <-results
	if min(a, b) != 201 || max(a, b) != 413 {
		t.Fatalf("concurrent blob commits returned %d and %d", a, b)
	}
}
