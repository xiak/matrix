package authorityprocess

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

func TestEventExchangeProcesses(t *testing.T) {
	const key = "MATRIX_EVENT_TEST_DSN"
	if os.Getenv(key) == "" {
		t.Skip("requires disposable PostgreSQL 18, Docker Compose and pinned product images")
	}
	runAuthorityProcessMode(t, authorityProcessEvents, key, "matrix_authority_process_events_", newProcessNodeFixture)
}

// Start the actual Linux authority on the original address. All existing
// dispatchers keep using the same endpoint and durable producer queues.
func composeEventAuthority(t *testing.T, ctx context.Context, root, dir string, env []string) func(...string) {
	t.Helper()
	stage := filepath.Join(dir, "audit-build")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	buildAuthorityLinuxBinary(t, ctx, root, stage, "matrix-audit", "./app/service/audit/cmd/matrix-audit")
	if err := os.WriteFile(filepath.Join(stage, "Dockerfile"), []byte("FROM scratch\nCOPY --chmod=0555 matrix-audit /matrix-audit\nUSER 65532:65532\nENTRYPOINT [\"/matrix-audit\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	project := "mx016-" + newManagedHexSuffix(t)
	archive := new(bytes.Buffer)
	tw := tar.NewWriter(archive)
	settings := map[string]string{}
	host := "host.docker.internal"
	if runtime.GOOS == "linux" {
		host = "127.0.0.1"
	}
	var pilot bool
	for _, item := range env {
		k, v, _ := strings.Cut(item, "=")
		switch {
		case strings.HasSuffix(k, "_FILE"):
			b, err := os.ReadFile(v)
			if err != nil {
				t.Fatal("read protected input")
			}
			if strings.HasSuffix(k, "_DSN_FILE") {
				u, err := url.Parse(string(b))
				if err != nil || u.Hostname() != "127.0.0.1" {
					t.Fatal("expected disposable loopback database")
				}
				u.Host = host + ":" + u.Port()
				clear(b)
				b = []byte(u.String())
			}
			name := k
			if k == "MATRIX_AUDIT_EXCHANGE_DSN_FILE" {
				pilot = true
				name = "exchange/runtime-dsn"
			}
			if tw.WriteHeader(&tar.Header{Name: name, Mode: 0400, Uid: 65532, Gid: 65532, Size: int64(len(b))}) != nil {
				t.Fatal("protected input header")
			}
			if _, err := tw.Write(b); err != nil {
				t.Fatal(err)
			}
			clear(b)
			v = "/private/" + k
		case k == "MATRIX_AUDIT_IAM_ENDPOINT":
			v = strings.Replace(v, "127.0.0.1", host, 1)
		}
		if k != "MATRIX_AUDIT_EXCHANGE_DSN_FILE" {
			settings[k] = v
		}
	}
	withJetStream := pilot && os.Getenv("MATRIX_EVENT_JETSTREAM") == "1"
	if withJetStream {
		password := []byte(newManagedHexSuffix(t) + newManagedHexSuffix(t) + newManagedHexSuffix(t))
		for _, name := range []string{"exchange/jetstream-password", "broker/password"} {
			if tw.WriteHeader(&tar.Header{Name: name, Mode: 0400, Uid: 65532, Gid: 65532, Size: int64(len(password))}) != nil {
				t.Fatal("protected broker input")
			}
			if _, err := tw.Write(password); err != nil {
				t.Fatal(err)
			}
		}
		clear(password)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	image := os.Getenv("MATRIX_EVENT_INIT_IMAGE")
	if image == "" {
		t.Fatal("MATRIX_EVENT_INIT_IMAGE must refer to the loaded PostgreSQL 18 image")
	}
	service := map[string]any{"image": project + ":test", "build": stage, "environment": settings, "read_only": true,
		"volumes": []string{"inputs:/private:ro"}, "cap_drop": []string{"ALL"}, "security_opt": []string{"no-new-privileges:true"}}
	if runtime.GOOS == "linux" {
		service["network_mode"] = "host"
	} else {
		service["ports"] = []string{settings["MATRIX_AUDIT_LISTEN_ADDRESS"] + ":8080"}
		settings["MATRIX_AUDIT_LISTEN_ADDRESS"] = "0.0.0.0:8080"
		service["extra_hosts"] = []string{"host.docker.internal:host-gateway"}
	}
	volumes := []string{"inputs:/private"}
	if pilot {
		if os.Getenv("MATRIX_EVENT_SITE") == "1" {
			settings["MATRIX_AUDIT_SITES"] = "1"
		}
		volumes = append(volumes, "exchange-private:/private/exchange")
	}
	if withJetStream {
		volumes = append(volumes, "broker-private:/private/broker")
		if runtime.GOOS != "linux" {
			service["networks"] = []string{"default"}
		}
	}
	manifest, err := json.Marshal(map[string]any{"services": map[string]any{"audit": service, "stage": map[string]any{
		"image": image, "network_mode": "none", "entrypoint": []string{"tar", "-xpf", "-", "-C", "/private"}, "volumes": volumes}}, "volumes": map[string]any{"inputs": map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	path := writeProtectedFile(t, dir, "compose.json", manifest)
	options := []string{"compose", "-p", project, "-f", path}
	if pilot {
		options = append(options, "-f", filepath.Join(root, "deploy", "events", "compose.yaml"))
	}
	if withJetStream {
		options = append(options, "-f", filepath.Join(root, "deploy", "events", "jetstream.yaml"))
		if runtime.GOOS == "linux" {
			override := writeProtectedFile(t, dir, "host.yaml", []byte(`services:
  audit:
    networks: !reset []
    extra_hosts: ["event-broker:127.0.0.1"]
  event-broker:
    networks: [default]
    ports: ["127.0.0.1:4222:4222"]
`))
			options = append(options, "-f", override)
		}
	}
	run := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "docker", append(options, args...)...)
		if args[0] == "run" {
			c.Stdin = archive
		}
		if output, err := c.CombinedOutput(); err != nil {
			t.Fatalf("compose %s: %v %s", args[0], err, output)
		}
	}
	defer clear(archive.Bytes())
	t.Cleanup(func() {
		if err := exec.Command("docker", append(options, "down", "-v")...).Run(); err != nil {
			t.Error("compose teardown")
		}
		_ = exec.Command("docker", "image", "rm", project+":test").Run()
	})
	run("run", "--rm", "-T", "--no-deps", "stage")
	if withJetStream {
		run("up", "-d", "--wait", "event-broker")
	}
	run("up", "-d", "--build", "audit")
	t.Log("audit image", strings.TrimSpace(string(eventCommand(t, ctx, "image", "inspect", "--format", "{{.Id}}", project+":test"))))
	return run
}
func eventCommand(t *testing.T, ctx context.Context, args ...string) []byte {
	t.Helper()
	b, err := exec.CommandContext(ctx, "docker", args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func waitEventAuthority(t *testing.T, ctx context.Context, endpoint string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		r, err := http.Get(endpoint + "/ready")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("compose audit readiness")
}
func exerciseEventExchange(t *testing.T, ctx context.Context, admin *pgx.Conn, managed managedProductRuntime, iam, endpoint, paas, devops, owner string, source eventSource, compose func(...string), exchangeDB *pgx.Conn, root, installation, principal string, rollback func(func()), browser func(string, string)) {
	t.Helper()
	first := managedMySQLFixture(t, "east", managed.images.mysql)
	second := managedMySQLFixture(t, "west", managed.images.mysql)
	second.tenantID = "account-" + newManagedHexSuffix(t)
	login := "event." + newManagedHexSuffix(t)
	res := performJSON(t, http.MethodPost, iam+"/v1/accounts", owner, map[string]any{"id": second.tenantID, "displayName": "Retail West", "rootLoginName": login, "rootDisplayName": "West owner", "initialPassword": initialDeveloperPassword, "requestId": "west-account"})
	if res.Status != 201 {
		t.Fatal("account", res.Status)
	}
	west := loginIAM(t, iam, login, initialDeveloperPassword, "west-login")
	changePasswordIAM(t, iam, west.Credential, initialDeveloperPassword, changedDeveloperPassword, "west-rotate")
	reader := createIAMUser(t, iam, owner, "event.reader", "Event reviewer", initialReaderPassword, "reviewer")
	user := loginIAM(t, iam, "event.reader@organization-process", initialReaderPassword, "reviewer-login")
	changePasswordIAM(t, iam, user.Credential, initialReaderPassword, changedReaderPassword, "reviewer-password")
	read := func(key, cursor string, size, status int) auditv1.TimelinePage {
		t.Helper()
		var page auditv1.TimelinePage
		r := performJSON(t, http.MethodPost, endpoint+"/v1/timeline:query", key, auditv1.TimelineRequest{PageSize: size, Cursor: cursor})
		if r.Status != status {
			t.Fatalf("timeline status %d want %d", r.Status, status)
		}
		if status == 200 && (json.Unmarshal(r.Body, &page) != nil || page.Kind != "AuditTimelinePage" || page.Entries == nil) {
			t.Fatal("invalid page")
		}
		return page
	}
	read(user.Credential, "", 1, 403)
	waitAllIAMOutboxDelivered(t, ctx, admin)
	attachment := grantEventReader(t, iam, owner, reader.ID)
	scope, _ := json.Marshal([2]string{installation, "organization-process"})
	if _, err := exchangeDB.Exec(ctx, `INSERT INTO exchange.grants(scope,principal,operate,approve) VALUES($1,$2,true,true),($1,$3,false,true)`, string(scope), principal, string(reader.ID)); err != nil {
		t.Fatal(err)
	}
	gate := pilotGate{t: t, ctx: ctx, db: exchangeDB, endpoint: endpoint, scope: string(scope), owner: owner, reviewer: user.Credential, foreign: west.Credential}
	gate.inject("REVOKE USAGE ON SCHEMA exchange FROM matrix_exchange_runtime")
	gate.execute(owner, gate.command(auditv1.SourcePaaS, "status", 0, ""), 503)
	read(owner, "", 1, 200)
	gate.inject("GRANT USAGE ON SCHEMA exchange TO matrix_exchange_runtime")
	gate.activate(t, auditv1.SourcePaaS, "com.xiak.matrix.installation.created.v1")
	gate.activate(t, auditv1.SourceDevOps, "com.xiak.matrix.pipeline-run.completed.v1")
	changeOrder := triggerOrderCheck(t, ctx, admin, devops, source, owner)
	waitOrderChanges(t, ctx, admin, 1)
	var sites []*linuxSite
	if os.Getenv("MATRIX_EVENT_SITE") == "1" {
		sites = commissionSites(t, ctx, root, exchangeDB, endpoint, paas, installation, []string{principal, string(west.Session.PrincipalID)}, []string{owner, west.Credential}, []string{"organization-process", second.tenantID}, string(reader.ID), user.Credential, iam)
	}
	var deniedRequest string
	for i, item := range []struct {
		p   managedProductFixture
		key string
	}{{first, owner}, {second, west.Credential}} {
		product := item.p
		t.Cleanup(func() { cleanupManagedProduct(t, product) })
		started := time.Now()
		target := paas
		if sites != nil {
			target = sites[i].gateway
		}
		instance := orderTrialResource(t, ctx, target, serviceTeam{credential: item.key}, product, nil)
		if i == 0 {
			denied := performJSONWithIdempotency(t, http.MethodPost, target+"/managed-services/v1/service-installations", user.Credential, "unapproved-order-db",
				managedservicev1.CreateInstallationRequest{ID: "unapproved-order-db", Name: "Unapproved order database", OfferingID: instance.OfferingID, QuotaEntitlementID: instance.QuotaEntitlementID, RegionID: instance.RegionID})
			deniedRequest = denied.Header.Get("X-Request-ID")
			if denied.Status != 403 || deniedRequest == "" {
				t.Fatal("unauthorized MySQL order", denied.Status)
			}
		}
		project := assertManagedProductRuntime(t, ctx, instance, managed, product)
		password, err := readManagedProductCredential(ctx, managed, product, project)
		if err != nil {
			t.Fatal(err)
		}
		assertMySQLTenantMarker(t, ctx, instance, password, fmt.Sprintf("store-%d", i), true)
		clear(password)
		t.Logf("MySQL %d to queryable %v", i, time.Since(started))
	}
	waitAllPaaSOutboxDelivered(t, ctx, admin)
	waitAllIAMOutboxDelivered(t, ctx, admin)
	a := read(owner, "", 1, 200)
	if a.NextCursor == "" {
		t.Fatal("missing audit continuation")
	}
	read(west.Credential, a.NextCursor, 1, http.StatusUnprocessableEntity)
	for _, scope := range []struct {
		p   managedProductFixture
		key string
	}{{first, owner}, {second, west.Credential}} {
		page := read(scope.key, "", 100, 200)
		if string(page.TenantID) != scope.p.tenantID {
			t.Fatal("returned the wrong tenant")
		}
		phases := map[auditv1.Action]int{}
		for _, e := range page.Entries {
			if e.ResourceID != "" && e.ResourceID != scope.p.installationID && (e.Action != auditv1.ActionDevOpsPipelineRunCompleted || scope.key != owner || e.Outcome != auditv1.OutcomeCancelled) {
				t.Fatal("cross-account resource")
			}
			phases[e.Action]++
		}
		if scope.key == owner && phases[auditv1.ActionDevOpsPipelineRunCompleted] != 1 {
			t.Fatal("missing cancelled run")
		}
		t.Logf("scope %s facts %v", scope.p.tenantID, phases)
		if phases[auditv1.ActionManagedServiceInstallationCreated] != 1 || phases[auditv1.ActionManagedServiceInstallationReady] != 1 {
			t.Fatal("incomplete lifecycle")
		}
		if scope.key == owner && !slices.ContainsFunc(page.Entries, func(e auditv1.TimelineEntry) bool {
			return e.Action == auditv1.ActionIAMAuthorizationDecided && e.Result == auditv1.ResultDenied && e.RequestID == deniedRequest && e.ResourceID == "" && e.DecisionID != ""
		}) {
			t.Fatal("missing denied decision")
		}
	}
	b := read(user.Credential, "", 1, 200)
	read(user.Credential, a.NextCursor, 1, http.StatusUnprocessableEntity)
	if b.NextCursor == "" {
		t.Fatal("reader cursor missing")
	}
	revokeIAMPolicyAttachment(t, iam, owner, attachment.ID, attachment.ResourceVersion, "revoke-event-reader")
	read(user.Credential, b.NextCursor, 1, 403)
	// Even a valid pilot grant cannot resurrect the revoked IAM permission.
	if _, err := exchangeDB.Exec(ctx, `UPDATE exchange.grants SET operate=true WHERE scope=$1 AND principal=$2`, string(scope), string(reader.ID)); err != nil {
		t.Fatal(err)
	}
	// A second grant is valid only in its own scope. Exercise both tenants
	// on the same pooled connections, even when the source IDs are known.
	otherScope, _ := json.Marshal([2]string{installation, second.tenantID})
	if _, err := exchangeDB.Exec(ctx, `INSERT INTO exchange.grants(scope,principal,operate,approve) VALUES($1,$2,true,false)`, string(otherScope), string(west.Session.PrincipalID)); err != nil {
		t.Fatal(err)
	}
	gate.deliver(t, compose, first.installationID)
	var admitted int
	if err := exchangeDB.QueryRow(ctx, `SELECT count(*) FROM exchange.accepted WHERE scope=$1 AND producer='PAAS'`, string(scope)).Scan(&admitted); err != nil || admitted != 2 {
		t.Fatal("accepted and ready must have separate identities", admitted, err)
	}
	if rollback != nil {
		rollback(func() {
			if res := performJSON(t, http.MethodPost, endpoint+"/v1/records:query", user.Credential, auditv1.QueryRecordsRequest{PageSize: 1}); res.Status != 403 {
				t.Fatal("predecessor revived revoked IAM permission", res.Status)
			}
			for _, key := range []string{owner, west.Credential} {
				var samples []time.Duration
				failures := 0
				for i := 0; i < 110; i++ {
					start := time.Now()
					base := performJSON(t, http.MethodPost, endpoint+"/v1/records:query", key, auditv1.QueryRecordsRequest{PageSize: 20})
					if base.Status == 503 {
						failures++
						continue
					}
					if base.Status != 200 {
						t.Fatal("predecessor", base.Status)
					}
					if i >= 10 {
						samples = append(samples, time.Since(start))
					}
				}
				if len(samples) < 80 {
					t.Fatal("predecessor errors", failures)
				}
				slices.Sort(samples)
				t.Logf("predecessor records east=%v n=%d unavailable=%d p50=%v p95=%v p99=%v", key == owner, len(samples), failures, samples[(len(samples)-1)/2], samples[(len(samples)*95-1)/100], samples[(len(samples)*99-1)/100])
			}
		})
		for _, producer := range []auditv1.Source{auditv1.SourcePaaS, auditv1.SourceDevOps} {
			s := gate.execute(owner, gate.command(producer, "status", 0, ""), 200)
			if s.State != "REVOKED" || len(s.Deliveries) != 1 || s.Deliveries[0].Receipt == "" {
				t.Fatal("rollback lost evidence or restored revoked grants")
			}
		}
	}
	for _, key := range []string{owner, west.Credential} {
		for _, kind := range []string{"records", "timeline"} {
			var times []time.Duration
			for i := 0; i < 110; i++ {
				start := time.Now()
				if kind == "records" {
					r := performJSON(t, http.MethodPost, endpoint+"/v1/records:query", key, auditv1.QueryRecordsRequest{PageSize: 20})
					if r.Status != 200 {
						t.Fatal("read baseline", r.Status)
					}
				} else {
					read(key, "", 20, 200)
				}
				if i >= 10 {
					times = append(times, time.Since(start))
				}
			}
			slices.Sort(times)
			t.Logf("%s east=%v n=100 p50=%v p95=%v p99=%v", kind, key == owner, times[49], times[94], times[98])
		}
	}
	waitAllIAMOutboxDelivered(t, ctx, admin)
	for _, key := range []string{owner, west.Credential} {
		r := performJSON(t, http.MethodPost, endpoint+"/v1/integrity:verify", key, auditv1.VerifyChainRequest{FromSequence: 1, MaximumRecords: auditv1.MaxVerifyRecords})
		var v auditv1.ChainVerification
		if r.Status != 200 || json.Unmarshal(r.Body, &v) != nil || v.State != auditv1.VerificationVerified || !v.Complete {
			t.Fatal("chain", r.Status, v.RecordCount)
		}
		t.Log("verified chain", v.RecordCount)
	}
	if browser != nil {
		// Reuse the first account's reviewer name in an independent account.
		// Its existing, already committed MySQL facts must not be sent on activation.
		reviewer := createIAMUser(t, iam, west.Credential, "event.reader", "West reviewer", initialReaderPassword, "west-reviewer")
		westReviewer := "event.reader@" + second.tenantID
		session := loginIAM(t, iam, westReviewer, initialReaderPassword, "west-reviewer-login")
		changePasswordIAM(t, iam, session.Credential, initialReaderPassword, changedReaderPassword, "west-reviewer-password")
		grantEventReader(t, iam, west.Credential, reviewer.ID)
		if _, err := exchangeDB.Exec(ctx, `INSERT INTO exchange.grants(scope,principal,operate,approve) VALUES($1,$2,false,true)`, string(otherScope), string(reviewer.ID)); err != nil {
			t.Fatal(err)
		}
		browser(login, westReviewer)
		status := gate.command(auditv1.SourcePaaS, "status", 0, "")
		eastStatus, westStatus := gate.execute(owner, status, 200), gate.execute(west.Credential, status, 200)
		if eastStatus.State != "REVOKED" || len(eastStatus.Deliveries) != 1 || eastStatus.Deliveries[0].Receipt == "" ||
			westStatus.State != "REVOKED" || westStatus.Revision != 8 || westStatus.Source == eastStatus.Source || len(westStatus.Deliveries) != 0 {
			t.Fatal("browser crossed scope, lost original receipt or delivered historical facts")
		}
		waitAllIAMOutboxDelivered(t, ctx, admin)
		for _, key := range []string{owner, west.Credential} {
			if chain := verifyAudit(t, endpoint, key); chain.State != auditv1.VerificationVerified || !chain.Complete {
				t.Fatal("post-browser verification")
			}
		}
	}
	if sites != nil {
		sites[0].control(user.Credential, "status", 0, 403)
	}
	if sites != nil || os.Getenv("MATRIX_EVENT_JETSTREAM") == "1" {
		createIAMPolicyAttachment(t, iam, owner, reader.ID, attachment.PolicyID, "grant-event-recovery")
	}
	if sites != nil {
		proveSiteRecovery(t, ctx, sites, first, second, browser)
		waitAllIAMOutboxDelivered(t, ctx, admin)
		for _, key := range []string{owner, west.Credential} {
			result := verifyAudit(t, endpoint, key)
			if result.State != auditv1.VerificationVerified || !result.Complete {
				t.Fatal("site control audit verification")
			}
			t.Log("verified after site recovery", result.RecordCount)
		}
	}
	if os.Getenv("MATRIX_EVENT_JETSTREAM") == "1" {
		// Regrant through IAM, using the same principal and policy. A revoked
		// pilot registration must not be resurrected by this fresh authorization.
		gate.exerciseRoutes(t, admin, compose, changeOrder)
		if browser != nil {
			browser("--t04", "")
			waitAllIAMOutboxDelivered(t, ctx, admin)
			if result := verifyAudit(t, endpoint, owner); !result.Complete || result.State != auditv1.VerificationVerified {
				t.Fatal("browser rebuild audit integrity")
			}
		}
	}

	if os.Getenv("MATRIX_EVENT_ARCHIVE") == "1" {
		exerciseArchive(t, ctx, root, admin, first.tenantID, second.tenantID)
	}

}

func grantEventReader(t *testing.T, iam, owner string, id iamv1.PrincipalID) iamv1.PolicyAttachment {
	t.Helper()
	r := performJSON(t, http.MethodPost, iam+"/v1/policies", owner, iamv1.CreatePolicyRequest{
		DisplayName: "Read evidence", RequestID: "create-evidence-policy", Document: iamv1.PolicyDocument{
			LanguageVersion: iamv1.PolicyLanguageVersion, Scope: iamv1.AuthorityScopeTenant,
			Statements: []iamv1.PolicyStatement{{SID: "read-events", Effect: iamv1.PolicyAllow,
				Actions:   []iamv1.Action{iamv1.ActionAuditRecordRead},
				Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceAuditRecord, Match: iamv1.PolicyResourceAnyInAuthority}}}}}})
	var p iamv1.PolicyDetail
	if r.Status != 201 || json.Unmarshal(r.Body, &p) != nil {
		t.Fatal("read policy", r.Status)
	}
	return createIAMPolicyAttachment(t, iam, owner, id, p.Policy.ID, "attach-evidence-"+string(id))
}

func triggerOrderCheck(t *testing.T, ctx context.Context, admin *pgx.Conn, endpoint string, source eventSource, owner string) func(int) {
	t.Helper()
	// All pushes are to this test’s private, loopback-only Gitea.
	checkout := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte("matrix:"+source.token)))
		cmd.Dir = checkout
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("order checkout", err)
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-b", "main")
	git("config", "user.name", "Xiak")
	git("config", "user.email", "Jellal@aliyun.com")
	commit := func(change string) string {
		if os.WriteFile(filepath.Join(checkout, "order.go"), []byte("package order\nfunc Dispatchable(stock, quantity int) bool { return "+change+" }\n"), 0600) != nil {
			t.Fatal("order change")
		}
		git("add", "order.go")
		git("commit", "-m", "Validate stock before dispatch")
		return git("rev-parse", "HEAD")
	}
	git("remote", "add", "origin", source.local+"/matrix/process.git")
	git("fetch", "origin", "main")
	git("merge", "--ff-only", "origin/main")
	base := commit("stock >= quantity")
	git("switch", "-c", "feat/order-validation")
	head := commit("quantity > 0 && stock >= quantity")
	origin := source.origin

	git("push", "origin", "main")
	git("push", "origin", "feat/order-validation")
	source.create(t, ctx, "repos/matrix/process/pulls", `{"head":"feat/order-validation","base":"main","title":"Block non-positive order quantity"}`)
	for i := 0; ; i++ {
		r := performJSON(t, http.MethodGet, endpoint+"/v1/repository-bindings/"+string(devopsRepositoryBindingID), owner, nil)
		var binding devopsv1.RepositoryBinding
		if json.Unmarshal(r.Body, &binding) == nil && binding.Status.Health == devopsv1.RepositoryBindingReady {
			break
		}
		if i >= 100 {
			t.Fatalf("order source readiness %d %+v", r.Status, binding.Status)
		}
		time.Sleep(500 * time.Millisecond)
	}

	repo := map[string]any{"id": 1, "full_name": "matrix/process", "url": origin + "/api/v1/repos/matrix/process", "html_url": origin + "/matrix/process", "clone_url": origin + "/matrix/process.git", "object_format_name": "sha1"}
	submit := func(iteration int) {
		action := "opened"
		if iteration > 0 {
			action = "synchronized"
			head = commit(fmt.Sprintf("quantity > 0 && quantity <= %d && stock >= quantity", 1000+iteration))
			git("push", "origin", "feat/order-validation")
		}
		payload := map[string]any{"action": action, "number": 1, "repository": repo, "pull_request": map[string]any{
			"number": 1, "base": map[string]any{"ref": "main", "sha": base, "repo_id": 1, "repo": repo}, "head": map[string]any{"ref": "feat/order-validation", "sha": head, "repo_id": 1}}}
		body, _ := json.Marshal(payload)
		mac := hmac.New(sha256.New, source.secret)
		mac.Write(body)
		for range 2 {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/source-ingress/organization-process/"+string(devopsSourceConnectionID), bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Gitea-Delivery", fmt.Sprintf("123e4567-e89b-42d3-a456-%012d", 702+iteration))
			req.Header.Set("X-Gitea-Event", "pull_request")
			req.Header.Set("X-Gitea-Signature", hex.EncodeToString(mac.Sum(nil)))
			res, err := processHTTPClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 204 {
				t.Fatal("signed order change", res.StatusCode)
			}
		}
		var b []byte
		var count int
		var run devopsv1.PipelineRun
		err := admin.QueryRow(ctx, `SELECT document,count(*) OVER() FROM delivery.pipeline_runs WHERE tenant_id='organization-process' ORDER BY created_at DESC LIMIT 1`).Scan(&b, &count)
		if err != nil || count != iteration+1 || json.Unmarshal(b, &run) != nil || devopsv1.ValidatePipelineRun(run) != nil {
			t.Fatal("admitted run", count, err)
		}
		r := performJSONWithHeaders(t, http.MethodPost, endpoint+"/v1/runs/"+string(run.ID)+"/cancel", owner, fmt.Sprintf("cancel-order-validation-%d", iteration), nil,
			map[string]string{"If-Match": fmt.Sprintf(`"%d"`, run.Status.ResourceVersion)})
		if r.Status != 200 || json.Unmarshal(r.Body, &run) != nil || run.Status.State != devopsv1.PipelineRunCancelled {
			t.Fatal("cancel pending run", r.Status, run.Status.State)
		}
	}
	submit(0)
	t.Log("duplicate signed order change produced one cancelled run")
	return submit
}

type eventSource struct {
	origin, local, token string
	secret               []byte
}

func (s eventSource) create(t *testing.T, ctx context.Context, path, body string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.local+"/api/v1/"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "token "+s.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := processHTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 201 {
		var e struct{ Message string }
		_ = json.NewDecoder(res.Body).Decode(&e)
		t.Fatalf("gitea %s %d %s", path, res.StatusCode, e.Message)
	}
}

func provisionEventSource(t *testing.T, ctx context.Context, webhook, fetch, report, trust string) eventSource {
	t.Helper()
	upstream := &url.URL{Scheme: "http"}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	original := proxy.Director
	proxy.Director = func(r *http.Request) {
		host := r.Host
		original(r)
		r.Header.Set("X-Forwarded-Host", host)
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	provider := httptest.NewTLSServer(proxy)
	t.Cleanup(provider.Close)
	s := eventSource{origin: provider.URL, secret: []byte(newManagedHexSuffix(t) + newManagedHexSuffix(t) + newManagedHexSuffix(t))}
	t.Cleanup(func() { clear(s.secret) })
	name := "mx016-gitea-" + newManagedHexSuffix(t)
	image := os.Getenv("MATRIX_EVENT_GITEA_IMAGE")
	if image == "" {
		t.Fatal("set MATRIX_EVENT_GITEA_IMAGE to a loaded Gitea image ID")
	}
	eventCommand(t, ctx, "run", "--rm", "-d", "--pull=never", "--name", name, "-p", "127.0.0.1::3000",
		"-e", "GITEA__security__INSTALL_LOCK=true", "-e", "GITEA__server__ROOT_URL="+s.origin+"/",
		"-e", "GITEA__server__LOCAL_ROOT_URL=http://localhost:3000/", "-e", "GITEA__server__OFFLINE_MODE=true", "-e", "GITEA__server__DISABLE_SSH=true",
		"-e", "GITEA__actions__ENABLED=false", "-e", "GITEA__service__DISABLE_REGISTRATION=true", image)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	upstream.Host = strings.TrimSpace(string(eventCommand(t, ctx, "port", name, "3000/tcp")))
	s.local = upstream.String()
	for i := 0; ; i++ {
		if i >= 100 {
			t.Fatal("Gitea not ready")
		}
		resp, err := processHTTPClient().Get(s.local + "/api/v1/version")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	eventCommand(t, ctx, "exec", name, "gitea", "admin", "user", "create", "--username", "matrix", "--email", "matrix@example.invalid", "--random-password", "--random-password-length", "36", "--must-change-password=false")
	token := func(label, permissions string) string {
		b := eventCommand(t, ctx, "exec", name, "gitea", "admin", "user", "generate-access-token", "--username", "matrix", "--token-name", label, "--scopes", permissions, "--raw")
		defer clear(b)
		return strings.TrimSpace(string(b))
	}
	s.token = token("change", "write:repository,write:user,write:issue")
	s.create(t, ctx, "user/repos", `{"name":"process","private":true,"default_branch":"main","auto_init":true}`)
	scope := devopsv1.ResourceScope{TenantID: "organization-process"}
	for _, input := range []struct {
		root    string
		purpose sourcecredential.Purpose
		ref     devopsv1.ResourceID
		value   []byte
	}{
		{webhook, sourcecredential.PurposeWebhook, "secret-webhook-process", s.secret},
		{fetch, sourcecredential.PurposeFetch, "secret-fetch-process", []byte(token("fetch", "read:repository,read:user"))},
		{report, sourcecredential.PurposeReport, "secret-report-process", []byte(token("report", "write:repository,read:user"))},
	} {
		dirName, err := sourcecredential.DirectoryName(input.purpose, scope, input.ref)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(input.root, dirName)
		if err = os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		key, err := sourcecredential.NewMaterial(input.purpose, input.value, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := sourcecredential.Encode(input.purpose, key)
		key.Clear()
		if err != nil {
			t.Fatal(err)
		}
		writeProtectedFile(t, dir, sourcecredential.MaterialFilename, b)
		clear(b)
	}
	d, err := sourcetrust.DirectoryName(scope, s.origin)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(trust, d)
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bundle, err := sourcetrust.Canonicalize(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw}), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedFile(t, dir, sourcetrust.BundleFilename, bundle)
	return s
}

// Run the installed schema in this disposable database only. Keep its
// source in Git (98276d867), not in a parallel set of runtime migrations.
func exerciseInstalledRoutes(t *testing.T, ctx context.Context, db *pgx.Conn, path string) func() {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != "a87de4209b2e546d94e82949cedd1d5607456dea39fdea53e61b5b9ad5faf396" {
		t.Fatal("expected the pre-catalog exchange schema from #137")
	}
	if _, err = db.Exec(ctx, string(body)); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `
 INSERT INTO exchange.sources(scope,producer) VALUES('upgrade','DEVOPS');
 INSERT INTO exchange.grants(scope,principal,operate,approve,replay) VALUES('upgrade','author',true,false,true),('upgrade','reviewer',false,true,false);
 INSERT INTO exchange.subscriptions(scope,producer,subscription,transport,state,revision,owner_id,reviewer,event_type,prefix,position)
 SELECT 'upgrade','DEVOPS',p||'-'||k,p,CASE WHEN k='retired' THEN 'REVOKED' ELSE 'ACTIVE' END,7,'author','reviewer','com.xiak.matrix.pipeline-run.completed.v1','orders',42
 FROM unnest(ARRAY['postgres','jetstream']) p CROSS JOIN unnest(ARRAY['live','retired']) k;
 INSERT INTO exchange.accepted(scope,producer,event_id,content,digest)
 SELECT 'upgrade','DEVOPS',v,v::bytea,encode(sha256(v::bytea),'hex') FROM unnest(ARRAY['pending','sent','dead','confirmed']) v;
 INSERT INTO exchange.deliveries(scope,producer,subscription,event_id,revision,state,generation,attempts,receipt)
 SELECT scope,producer,subscription,event_id,7,
  CASE event_id WHEN 'pending' THEN 'PENDING' WHEN 'sent' THEN 'UNKNOWN' WHEN 'dead' THEN 'DEAD' ELSE 'CONFIRMED' END,
  CASE WHEN event_id='pending' THEN 0 ELSE 3 END, CASE WHEN event_id='dead' THEN 3 ELSE 0 END,CASE WHEN event_id='confirmed' THEN gen_random_uuid() END
 FROM exchange.subscriptions JOIN exchange.accepted USING(scope,producer);
 INSERT INTO exchange.projection(scope,producer,subscription,event_id,receipt,content)
 SELECT scope,producer,subscription,event_id,coalesce(receipt,gen_random_uuid()),content FROM exchange.deliveries JOIN exchange.accepted USING(scope,producer,event_id) WHERE event_id IN ('confirmed','sent');
 INSERT INTO exchange.inbox(scope,producer,subscription,event_id,content)
 SELECT scope,producer,subscription,event_id,content FROM exchange.projection WHERE subscription LIKE 'jetstream%';
 INSERT INTO exchange.replays(scope,producer,subscription,actor,revision)
 SELECT scope,producer,subscription,'author',revision FROM exchange.subscriptions WHERE state='ACTIVE';
 INSERT INTO exchange.replay_manifest SELECT scope,id,1,'confirmed',digest FROM exchange.replays JOIN exchange.accepted USING(scope,producer) WHERE event_id='confirmed';`)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		var b strings.Builder
		for _, name := range []string{"sources", "grants", "subscriptions", "accepted", "deliveries", "inbox", "projection", "replays", "replay_manifest"} {
			fields := "to_jsonb(t)"
			if name == "subscriptions" {
				fields += " - 'transport' - 'route_epoch' - 'route_digest' - 'requires_inbox'"
			}
			var rows string
			if err := db.QueryRow(ctx, "SELECT jsonb_agg(x ORDER BY x)::text FROM (SELECT "+fields+" x FROM exchange."+pgx.Identifier{name}.Sanitize()+" t WHERE scope='upgrade') a").Scan(&rows); err != nil {
				t.Fatal(err)
			}
			b.WriteString(rows)
		}
		return b.String()
	}
	before := snapshot()
	return func() {
		if snapshot() != before {
			t.Fatal("subscription upgrade changed grants, approval, pending effects or receipts")
		}
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM exchange.subscriptions WHERE scope='upgrade' AND route_epoch=1 AND
   ((subscription LIKE 'postgres%' AND transport='direct' AND NOT requires_inbox AND route_digest=encode(sha256('timeline.v1/local-transaction-v1'::bytea),'hex')) OR
    (subscription LIKE 'jetstream%' AND transport='relay' AND requires_inbox AND route_digest=encode(sha256('timeline.v1/internal-stream-inbox-v1'::bytea),'hex')))`).Scan(&n); err != nil || n != 4 {
			t.Fatal("unsafe route conversion", err, n)
		}
		t.Log("preserved both installed routes across two upgrades, including revoked, pending, unknown, dead, replaying and confirmed records")
	}
}

func prepareExchangeStore(t *testing.T, ctx context.Context, admin *pgx.Conn, root, dir string) (*pgx.Conn, string) {
	t.Helper()
	config := admin.Config().Copy()
	config.Database = "matrix_events_" + newManagedHexSuffix(t)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{config.Database}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	schema, err := os.ReadFile(filepath.Join(root, "app/service/audit/internal/data/exchange/schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	var verify func()
	if old := os.Getenv("MATRIX_EVENT_LEGACY_SCHEMA"); old != "" {
		verify = exerciseInstalledRoutes(t, ctx, db, old)
	}
	for range 2 {
		if _, err = db.Exec(ctx, string(schema)); err != nil {
			t.Fatal(err)
		}
		if verify != nil {
			verify()
		}
	}
	if os.Getenv("MATRIX_EVENT_SITE") == "1" {
		schema, err := os.ReadFile(filepath.Join(root, "app/service/audit/internal/data/site/schema.sql"))
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err = db.Exec(ctx, string(schema)); err != nil {
				t.Fatal(err)
			}
		}
	}
	login := "exchange_" + newManagedHexSuffix(t)
	createProcessLogin(t, ctx, db, login, "matrix_exchange_runtime")
	return db, writeProtectedFile(t, dir, "exchange-dsn", []byte(runtimeDSN(t, config, login, processDBPassword)))
}

type pilotGate struct {
	t                                         *testing.T
	ctx                                       context.Context
	db                                        *pgx.Conn
	endpoint, scope, owner, reviewer, foreign string
}

func (g pilotGate) execute(key string, r auditv1.ExchangeRequest, want int) auditv1.ExchangeStatus {
	g.t.Helper()
	result := performJSON(g.t, http.MethodPost, g.endpoint+"/v1/exchange:execute", key, r)
	if result.Status != want {
		g.t.Fatalf("exchange %s %s %s status %d want %d", r.Producer, r.Subscription, r.Command, result.Status, want)
	}
	var s auditv1.ExchangeStatus
	if want == 200 && (json.Unmarshal(result.Body, &s) != nil || s.State == "" || s.Producer != r.Producer || s.Deliveries == nil) {
		g.t.Fatal("malformed exchange response")
	}
	if want != 200 && bytes.Contains(result.Body, []byte("deliveries")) {
		g.t.Fatal("leaked deliveries")
	}
	return s
}

func (g pilotGate) command(producer auditv1.Source, cmd string, revision uint64, id string) auditv1.ExchangeRequest {
	r := auditv1.ExchangeRequest{Producer: producer, Command: cmd, Revision: revision, DeliveryID: id}
	if cmd != "status" {
		r.RequestID = "evt-" + newManagedHexSuffix(g.t)
	}
	return r
}
func (g pilotGate) activate(t *testing.T, source auditv1.Source, kind string) {
	g.activateRoute(t, source, kind, "", "", 0)
}
func (g pilotGate) activateRoute(t *testing.T, source auditv1.Source, kind, name, transport string, rate int) {
	command := func(source auditv1.Source, cmd string, rev uint64, id string) auditv1.ExchangeRequest {
		r := g.command(source, cmd, rev, id)
		r.Subscription = name
		return r
	}
	t.Helper()
	status := command(source, "status", 0, "")
	if name == "" {
		g.execute(g.foreign, status, 403)
	}
	r := command(source, "register", 0, "")
	s := g.execute(g.owner, r, 200)
	if g.execute(g.owner, r, 200).Source != s.Source || s.Source == "" {
		t.Fatal("registration replay")
	}
	changed := command(source, "verify", s.Revision, "")
	changed.RequestID = r.RequestID
	g.execute(g.owner, changed, 409)
	s = g.execute(g.owner, command(source, "verify", s.Revision, ""), 200)
	r = command(source, "preview", s.Revision, "")
	r.EventType = kind
	for _, opt := range s.Routes {
		if opt.ID == transport || transport == "" && !opt.Durable {
			r.Route = &opt
			break
		}
	}
	if r.Route == nil {
		t.Fatalf("missing route %s", transport)
	}
	r.RatePerSecond = rate
	r.Destination = "https://example.invalid"
	g.execute(g.owner, r, 400)
	r.Destination = "timeline.v1"
	stale := r
	fake := *r.Route
	fake.Epoch++
	stale.Route = &fake
	g.execute(g.owner, stale, 409)
	s = g.execute(g.owner, r, 200)
	if s.Route == nil || *s.Route != *r.Route || s.EventType != kind || len(s.Deliveries) > 0 || s.Destination != r.Destination {
		t.Fatal("preview leaked data or mutated destination")
	}
	r = command(source, "approve", s.Revision, "")
	g.execute(g.owner, r, 403)
	if name == "" {
		g.execute(g.foreign, r, 403)
	}
	r.Revision--
	g.execute(g.reviewer, r, 409)
	r.Revision++
	s = g.execute(g.reviewer, r, 200)
	if s.State != "APPROVED" {
		t.Fatal(s.State)
	}
	s = g.execute(g.owner, command(source, "activate", s.Revision, ""), 200)
	if s.State != "ACTIVE" || s.Revision != 5 {
		t.Fatal("activation")
	}
}
func (g pilotGate) inject(query string) {
	g.t.Helper()
	if _, err := g.db.Exec(g.ctx, query); err != nil {
		g.t.Fatal(err)
	}
}

func (g pilotGate) deliver(t *testing.T, compose func(...string), installation string) {
	t.Helper()
	for _, source := range []auditv1.Source{auditv1.SourcePaaS, auditv1.SourceDevOps} {
		r := g.command(source, "collect", 5, "")
		s := g.execute(g.owner, r, 200)
		if s.State != "ACTIVE" || len(s.Deliveries) != 1 {
			t.Fatalf("collect %s got %d", source, len(s.Deliveries))
		}
		item := s.Deliveries[0]
		id := item.ID
		replay := g.execute(g.owner, r, 200)
		if len(replay.Deliveries) != 1 || replay.Deliveries[0] != item {
			t.Fatal("repeated collection changed identity")
		}
		more := g.execute(g.owner, g.command(source, "collect", 5, ""), 200)
		if len(more.Deliveries) != 1 || more.Deliveries[0] != item {
			t.Fatal("repeated range or read feedback")
		}
		if source == auditv1.SourcePaaS {
			if item.Event.Subject != "service-installations/"+installation || item.Event.Data.OperationRef == "" || item.Event.Data.Result != auditv1.ResultAccepted {
				t.Fatal("created view")
			}
		} else if item.Event.Data.Outcome != auditv1.OutcomeCancelled || item.Event.Data.Result != auditv1.ResultSucceeded {
			t.Fatal("cancelled view")
		}
		send := g.command(source, "send", s.Revision, id)
		g.execute(g.foreign, send, 409)
		hidden := g.execute(g.foreign, g.command(source, "status", 0, id), 200)
		if len(hidden.Deliveries) != 0 || hidden.State != "UNREGISTERED" || hidden.Source != "" || hidden.More || hidden.Revision != 0 {
			t.Fatal("cross-tenant delivery or count disclosure")
		}
		g.execute(g.reviewer, send, 403)
		if source == auditv1.SourcePaaS {
			g.inject(`CREATE FUNCTION exchange.fail_ack() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'commit interrupted';END $$;
        CREATE TRIGGER fail_ack BEFORE UPDATE ON exchange.deliveries FOR EACH ROW WHEN (NEW.state='CONFIRMED') EXECUTE FUNCTION exchange.fail_ack()`)
			g.execute(g.owner, send, 503)
			g.inject(`DROP TRIGGER fail_ack ON exchange.deliveries;DROP FUNCTION exchange.fail_ack()`)
			start := time.Now()
			compose("kill", "audit")
			compose("up", "-d", "--no-build", "--force-recreate", "audit")
			waitEventAuthority(t, g.ctx, g.endpoint)
			t.Logf("killed container to ready %v", time.Since(start))
			unknown := g.execute(g.owner, send, 200)
			if len(unknown.Deliveries) != 1 || unknown.Deliveries[0].State != "UNKNOWN" {
				t.Fatal("blind re-send")
			}
			s = g.execute(g.owner, g.command(source, "reconcile", 5, id), 200)
		} else {
			g.inject(`CREATE FUNCTION exchange.fail_receive() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'receiver unavailable';END $$;
        CREATE TRIGGER fail_receive BEFORE INSERT ON exchange.projection FOR EACH ROW EXECUTE FUNCTION exchange.fail_receive()`)
			g.execute(g.owner, send, 503)
			g.inject(`DROP TRIGGER fail_receive ON exchange.projection;DROP FUNCTION exchange.fail_receive()`)
			s = g.execute(g.owner, g.command(source, "reconcile", 5, id), 200)
			if s.Deliveries[0].State != "PENDING" {
				t.Fatal("negative acknowledgment did not release claim")
			}
			s = g.execute(g.owner, g.command(source, "pause", 5, ""), 200)
			g.execute(g.owner, g.command(source, "send", s.Revision, id), 409)
			s = g.execute(g.owner, g.command(source, "resume", s.Revision, ""), 200)
			if at := s.Deliveries[0].RetryAt; at != nil {
				time.Sleep(time.Until(*at) + 30*time.Millisecond)
			}
			send = g.command(source, "send", s.Revision, id)
			s = g.execute(g.owner, send, 200)
		}
		if len(s.Deliveries) != 1 || s.Deliveries[0].State != "CONFIRMED" || s.Deliveries[0].Receipt == "" {
			t.Fatal("missing confirmation")
		}
		confirmed := s.Deliveries[0]
		again := g.execute(g.owner, send, 200)
		if len(again.Deliveries) != 1 || again.Deliveries[0] != confirmed {
			t.Fatal("replay changed receipt")
		}
		var receipt string
		var received []byte
		var count int
		err := g.db.QueryRow(g.ctx, `SELECT receipt::text,content,count(*) OVER() FROM exchange.projection WHERE scope=$1 AND producer=$2`, g.scope, source).Scan(&receipt, &received, &count)
		payload, _ := json.Marshal(confirmed.Event)
		if err != nil || count != 1 || receipt != confirmed.Receipt || !bytes.Equal(received, payload) {
			t.Fatal("receipt divergence", err)
		}
		s = g.execute(g.owner, g.command(source, "revoke", s.Revision, ""), 200)
		g.execute(g.owner, g.command(source, "send", s.Revision, id), 409)
		if g.execute(g.owner, g.command(source, "status", 0, id), 200).Deliveries[0] != confirmed {
			t.Fatal("revoke lost receipt")
		}
		t.Logf("producer=%s count=%d verified receipt and %d immutable bytes", source, count, len(payload))
	}
}

func (g pilotGate) exerciseRoutes(t *testing.T, admin *pgx.Conn, compose func(...string), change func(int)) {
	t.Helper()
	const producer = auditv1.SourceDevOps
	const kind = "com.xiak.matrix.pipeline-run.completed.v1"
	revisions := map[string]uint64{}
	command := func(name, cmd, id string) auditv1.ExchangeRequest {
		rev := revisions[name]
		if cmd == "status" {
			rev = 0
		}
		r := g.command(producer, cmd, rev, id)
		r.Subscription = name
		return r
	}
	activate := func(name, transport string, rate int) {
		g.activateRoute(t, producer, kind, name, transport, rate)
		revisions[name] = 5
	}
	issue := func(name, cmd, id string, want int) auditv1.ExchangeStatus {
		t.Helper()
		r := command(name, cmd, id)
		s := g.execute(g.owner, r, want)
		if want == 200 {
			if s.Subscription != name || s.Route == nil {
				t.Fatal("subscription identity")
			}
			revisions[name] = s.Revision
		}
		return s
	}
	waitDue := func(d auditv1.ExchangeDelivery) {
		if d.RetryAt == nil {
			t.Fatal("missing backoff")
		}
		time.Sleep(time.Until(*d.RetryAt) + 50*time.Millisecond)
	}
	pending := func(name string, want int) []auditv1.ExchangeDelivery {
		t.Helper()
		s := issue(name, "collect", "", 200)
		var items []auditv1.ExchangeDelivery
		for _, d := range s.Deliveries {
			if d.State == "PENDING" {
				items = append(items, d)
			}
		}
		if len(items) != want {
			t.Fatalf("%s pending=%d expected=%d", name, len(items), want)
		}
		return items
	}
	send := func(name string, d auditv1.ExchangeDelivery) string {
		t.Helper()
		s := issue(name, "send", d.ID, 200)
		if len(s.Deliveries) != 1 || s.Deliveries[0].Event.ID != d.Event.ID || s.Deliveries[0].Receipt == "" || s.Deliveries[0].State != "CONFIRMED" {
			t.Fatalf("%s missing original receipt", name)
		}
		return s.Deliveries[0].Receipt
	}
	activate("fast", "direct", 100)
	activate("broker", "relay", 100)
	activate("constrained", "direct", 1)
	activate("failure", "direct", 100)
	change(1)
	waitOrderChanges(t, g.ctx, admin, 2)
	pg, js := pending("fast", 1)[0], pending("broker", 1)[0]
	if pg.ID == js.ID || pg.Event != js.Event {
		t.Fatal("same event must fan out with independent delivery IDs")
	}
	issue("broker", "send", pg.ID, 409)
	if send("fast", pg) == send("broker", js) {
		t.Fatal("shared receipt")
	}
	hidden := g.execute(g.foreign, command("fast", "status", pg.ID), 200)
	if len(hidden.Deliveries) > 0 || len(hidden.Subscriptions) > 0 || hidden.Source != "" || hidden.Replay != nil {
		t.Fatal("foreign route exposed")
	}
	g.execute(g.foreign, command("fast", "send", pg.ID), 409)
	t.Log("same committed cancellation reached isolated PostgreSQL and JetStream recipients")
	change(2)
	waitOrderChanges(t, g.ctx, admin, 3)
	throttled := pending("constrained", 2)
	send("constrained", throttled[0])
	issue("constrained", "send", throttled[1].ID, 429)
	slow := pending("failure", 2)[0]
	g.inject(`CREATE FUNCTION exchange.target_offline() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated target unavailable';END $$;
 CREATE TRIGGER target_offline BEFORE INSERT ON exchange.projection FOR EACH ROW WHEN (NEW.subscription='failure') EXECUTE FUNCTION exchange.target_offline()`)
	pg, js = pending("fast", 1)[0], pending("broker", 1)[0]
	compose("kill", "event-broker")
	offline := time.Now()
	issue("broker", "send", js.ID, 503)
	t.Logf("unavailable broker returned in %v", time.Since(offline))
	if issue("broker", "status", js.ID, 200).Deliveries[0].State != "UNKNOWN" {
		t.Fatal("ambiguous broker write")
	}
	send("fast", pg)
	miss := issue("broker", "reconcile", js.ID, 200).Deliveries[0]
	waitDue(miss)
	start := time.Now()
	compose("up", "-d", "--wait", "--force-recreate", "event-broker")
	send("broker", js)
	t.Logf("broker loss isolated; restart through confirmed handoff %v", time.Since(start))
	send("constrained", throttled[1])
	for attempt := 1; attempt <= 3; attempt++ {
		issue("failure", "send", slow.ID, 503)
		d := issue("failure", "reconcile", slow.ID, 200).Deliveries[0]
		if d.Attempts != attempt {
			t.Fatal("retry count")
		}
		if attempt < 3 {
			waitDue(d)
		} else if d.State != "DEAD" || d.Failure != "RETRY_EXHAUSTED" {
			t.Fatal("missing dead letter")
		}
	}
	g.inject(`DROP TRIGGER target_offline ON exchange.projection; DROP FUNCTION exchange.target_offline()`)
	issue("failure", "send", slow.ID, 409)
	issue("failure", "requestRedrive", slow.ID, 200)
	issue("failure", "approveRedrive", slow.ID, 403)
	issue("failure", "redrive", slow.ID, 409)
	g.execute(g.reviewer, command("failure", "approveRedrive", slow.ID), 200)
	old := command("failure", "redrive", slow.ID)
	issue("failure", "pause", "", 200)
	issue("failure", "resume", "", 200)
	g.execute(g.owner, old, 409)
	issue("failure", "redrive", slow.ID, 403)
	issue("failure", "requestRedrive", slow.ID, 200)
	g.execute(g.reviewer, command("failure", "approveRedrive", slow.ID), 200)
	redrive := command("failure", "redrive", slow.ID)
	recovered := g.execute(g.owner, redrive, 200).Deliveries[0]
	if recovered.Receipt == "" || recovered.Event != slow.Event || recovered.Attempts != 4 || g.execute(g.owner, redrive, 200).Deliveries[0] != recovered {
		t.Fatal("redrive identity or approval was reused")
	}
	issue("failure", "redrive", slow.ID, 409)
	t.Log("rate rejection and three failures isolated; stale and self approvals blocked; fourth attempt confirmed once")

	// Deny replay by default. Pin the caller and the source window, then
	// revoke authority between batches. No flow may enqueue from this manifest.
	startReplay := func(name string, limit int, want int) *auditv1.ExchangeReplay {
		r := command(name, "startReplay", "")
		r.ReplayLimit = limit
		return g.execute(g.owner, r, want).Replay
	}
	step := func(name, cmd, id string, want int) *auditv1.ExchangeReplay {
		r := command(name, cmd, "")
		r.ReplayID = id
		return g.execute(g.owner, r, want).Replay
	}
	setReplay := func(enable bool) {
		if _, err := g.db.Exec(g.ctx, `UPDATE exchange.grants SET replay=$1 WHERE scope=$2 AND operate AND approve`, enable, g.scope); err != nil {
			t.Fatal(err)
		}
	}
	startReplay("fast", 1000, 403)
	setReplay(true)
	job := startReplay("fast", 1000, 200)
	if job == nil || job.Selected != 2 || job.Completed != 0 {
		t.Fatal("missing fixed replay window")
	}
	setReplay(false)
	step("fast", "advanceReplay", job.ID, 403)
	setReplay(true)
	step("broker", "advanceReplay", job.ID, 409)
	if step("fast", "cancelReplay", job.ID, 200).State != "CANCELLED" {
		t.Fatal("cancelled replay remained live")
	}
	step("fast", "advanceReplay", job.ID, 409)
	t.Log("replay grant revoked between commands, foreign subscription and cancelled job rejected")

	n := 30
	if os.Getenv("MATRIX_EVENT_LONG_RUN") == "1" {
		n = 100
	}
	// Alternate order for each pair. Each sample gets a distinct real git
	// revision and a committed DevOps terminal, with the same bytes on both paths.
	elapsed := map[string][]time.Duration{}
	var endToEnd []time.Duration
	for k := 0; k < n+3; k++ {
		change(k + 3)
		if k == 0 {
			waitOrderChanges(t, g.ctx, admin, k+4)
			blockedA := pending("constrained", 1)[0]
			blockedB := pending("failure", 2)[0]
			g.proveReservedSlot(t, command("constrained", "send", blockedA.ID), command("failure", "send", blockedB.ID), command("fast", "status", ""))
		}
		start := time.Now()
		waitOrderChanges(t, g.ctx, admin, k+4)
		routes := []string{"fast", "broker"}
		if k%2 == 1 {
			slices.Reverse(routes)
		}
		var original auditv1.ExchangeEvent
		for j, name := range routes {
			d := pending(name, 1)[0]
			if j == 0 {
				original = d.Event
			} else if d.Event != original {
				t.Fatal("comparison input drift")
			}
			if k == 0 && name == "broker" {
				g.inject(`CREATE FUNCTION exchange.block_stage() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'inbox unavailable'; END $$;
 CREATE TRIGGER block_stage BEFORE INSERT ON exchange.inbox FOR EACH ROW EXECUTE FUNCTION exchange.block_stage()`)
				issue(name, "send", d.ID, 503)
				g.inject(`DROP TRIGGER block_stage ON exchange.inbox; DROP FUNCTION exchange.block_stage()`)
				// Confirm the unacknowledged message is still present on both sides
				// of a hard restart, before any publisher is allowed to retry.
				pendingOnDisk := func() {
					compose("exec", "-T", "event-broker", "/bin/sh", "-ec", `wget -q -O - http://127.0.0.1:8222/jsz | grep -Eq '"messages":[[:space:]]*1,'`)
				}
				pendingOnDisk()
				compose("kill", "event-broker")
				compose("up", "-d", "--wait", "--force-recreate", "event-broker")
				pendingOnDisk()
				waitDue(issue(name, "reconcile", d.ID, 200).Deliveries[0])
				t.Log("one unacknowledged broker message survived forced replacement before retry")
			}
			before := time.Now()
			send(name, d)
			if k >= 3 {
				elapsed[name] = append(elapsed[name], time.Since(before))
			}
		}
		if k >= 3 {
			endToEnd = append(endToEnd, time.Since(start))
		}
		if (k+1)%10 == 0 {
			t.Logf("compared %d/%d signed order updates", k+1, n+3)
		}
	}
	report := func(name string, s []time.Duration) {
		slices.Sort(s)
		t.Logf("T04 %s n=%d p50=%v p95=%v p99=%v", name, len(s), s[(len(s)-1)/2], s[(len(s)*95-1)/100], s[(len(s)*99-1)/100])
	}
	for _, name := range []string{"fast", "broker"} {
		report(name, elapsed[name])
	}
	report("outbox wait + both collect/send", endToEnd)
	// The final event arrives after the rebuild snapshot, while the live
	// receiver is healthy. It must never leak into that older generation.
	job = startReplay("fast", 1000, 200)
	if job.Selected != n+5 {
		t.Fatal("rebuild missing facts", job.Selected)
	}
	change(n + 6)
	waitOrderChanges(t, g.ctx, admin, n+7)
	for _, name := range []string{"fast", "broker"} {
		send(name, pending(name, 1)[0])
	}
	fingerprints := func() string {
		var result string
		err := g.db.QueryRow(g.ctx, `SELECT encode(sha256(convert_to(string_agg(p.receipt::text||encode(sha256(p.content),'hex'),'' ORDER BY p.receipt),'UTF8')),'hex')
  FROM exchange.projection p WHERE p.scope=$1`, g.scope).Scan(&result)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := fingerprints()
	var checksum string
	for _, name := range []string{"fast", "broker"} {
		if name == "broker" {
			// The most recent n+5 items would be a different range, so also
			// verify the full n+6 projection independently against the manifest.
			job = startReplay(name, 1000, 200)
		}
		initial := job.Selected
		for job.State == "RUNNING" {
			prior := job.Completed
			job = step(name, "advanceReplay", job.ID, 200)
			if job.Selected != initial || job.Completed != min(initial, prior+25) {
				t.Fatal("replay scope changed")
			}
			if job.State == "RUNNING" {
				time.Sleep(275 * time.Millisecond)
			}
		}
		if job.State != "COMPLETE" || job.Completed != initial || len(job.Digest) != 64 {
			t.Fatal("incomplete replay")
		}
		err := g.db.QueryRow(g.ctx, `SELECT encode(sha256(convert_to(string_agg(encode(sha256(a.content),'hex'),'' ORDER BY m.ordinal),'UTF8')),'hex')
  FROM exchange.replay_manifest m JOIN exchange.accepted a ON a.scope=m.scope AND a.event_id=m.event_id AND a.producer='DEVOPS'
  WHERE m.scope=$1 AND m.replay_id::text=$2`, g.scope, job.ID).Scan(&checksum)
		if err != nil || checksum != job.Digest {
			t.Fatal("independent replay hash mismatch", err)
		}
		t.Log("read-only verification", name, job.Completed)
	}
	if fingerprints() != before {
		t.Fatal("rebuild changed a live receipt")
	}
	var pairs, distinct, inbox int
	err := g.db.QueryRow(g.ctx, `SELECT count(*),count(DISTINCT a.event_id),count(i.event_id)
 FROM exchange.projection a JOIN exchange.projection b USING(scope,producer,event_id)
 LEFT JOIN exchange.inbox i ON i.scope=a.scope AND i.producer=a.producer AND i.subscription='broker' AND i.event_id=a.event_id AND i.content=a.content
 WHERE a.scope=$1 AND a.subscription='fast' AND b.subscription='broker' AND a.content=b.content AND a.receipt<>b.receipt`, g.scope).Scan(&pairs, &distinct, &inbox)
	if err != nil || pairs != n+6 || distinct != pairs || inbox != pairs {
		t.Fatal("receipt parity", pairs, distinct, inbox, err)
	}
	t.Log("identical event bytes, distinct receipts, durable broker inbox", pairs)
	waitAllIAMOutboxDelivered(t, g.ctx, admin)
	for _, key := range []string{g.owner, g.foreign} {
		v := verifyAudit(t, g.endpoint, key)
		if !v.Complete || v.State != auditv1.VerificationVerified {
			t.Fatal("post-replay chain", v.RecordCount)
		}
		t.Log("post-replay complete chain", v.RecordCount)
	}
}

func waitOrderChanges(t *testing.T, ctx context.Context, admin *pgx.Conn, count int) {
	t.Helper()
	waitDatabase(t, ctx, "committed order run evidence", func() (bool, error) {
		var ok bool
		err := admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM delivery.audit_outbox d LEFT JOIN audit.records a ON a.source='DEVOPS' AND a.event_id=d.event_id
    WHERE d.status<>'DELIVERED' OR a.event_document IS DISTINCT FROM d.document)
    AND (SELECT count(*) FROM delivery.audit_outbox WHERE document->>'action'='devops.pipeline-run.completed' AND document->>'outcome'='CANCELLED')=$1`, count).Scan(&ok)
		return ok, err
	})
}

// Hold two actual target transactions behind a database lock. Concurrent
// callers cannot consume the last exchange connection allocated to other tenants.
func (g pilotGate) proveReservedSlot(t *testing.T, a, b, status auditv1.ExchangeRequest) {
	t.Helper()
	g.inject(`CREATE FUNCTION exchange.slow_target() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM pg_advisory_xact_lock(77132,92145); RETURN NEW; END $$;
 CREATE TRIGGER slow_target BEFORE INSERT ON exchange.projection FOR EACH ROW WHEN (NEW.subscription IN ('constrained','failure')) EXECUTE FUNCTION exchange.slow_target();
 SELECT pg_advisory_lock(77132,92145)`)
	results := make(chan int, 2)
	for _, cmd := range []auditv1.ExchangeRequest{a, b} {
		body, _ := json.Marshal(cmd)
		req, err := http.NewRequestWithContext(g.ctx, "POST", g.endpoint+"/v1/exchange:execute", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+g.owner)
		go func() {
			res, err := processHTTPClient().Do(req)
			if err != nil {
				results <- 0
				return
			}
			res.Body.Close()
			results <- res.StatusCode
		}()
	}
	deadline := time.Now().Add(1700 * time.Millisecond)
	for {
		var n int
		if err := g.db.QueryRow(g.ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND classid=77132 AND objid=92145 AND NOT granted`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("did not observe both blocked receivers")
		}
		time.Sleep(10 * time.Millisecond)
	}
	g.execute(g.owner, status, 429)
	start := time.Now()
	if v := g.execute(g.foreign, status, 200); v.State != "UNREGISTERED" || len(v.Deliveries) != 0 {
		t.Fatal("exposed hot tenant data")
	}
	t.Logf("isolated tenant read completed in %v with two blocked receivers", time.Since(start))
	g.inject(`SELECT pg_advisory_unlock(77132,92145)`)
	for range 2 {
		if code := <-results; code != 200 {
			t.Fatal("receiver failed after releasing lock", code)
		}
	}
	g.inject(`DROP TRIGGER slow_target ON exchange.projection; DROP FUNCTION exchange.slow_target()`)
}
