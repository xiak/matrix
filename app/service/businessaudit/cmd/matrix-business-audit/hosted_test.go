package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
	"github.com/xiak/matrix/test/saashosting"
)

// Run intake without ELK or tenancy. The operator changes a subscription
// while an older application image still holds its original secret snapshot.
func TestHostedAuditUpgrade(t *testing.T) {
	image, previous := env("HOSTED_IMAGE"), env("PREVIOUS_IMAGE")
	if image == "" || previous == "" || env("PREVIOUS_BINARY") == "" {
		t.Skip("requires two distinct disposable audit images")
	}
	if image == previous {
		t.Fatal("same image cannot prove upgrade")
	}
	ctx := t.Context()
	db := provisionProducts(t)
	password := fixtureKey()
	if _, err := db.admin.Exec(ctx, "CREATE USER audit_beta PASSWORD '"+password+"'"); err != nil {
		t.Fatal("audit role")
	}
	control := postgres.Authority{Directory: db.policies}
	plan := domain.Plan{Revision: "first", EventsPerDay: 10, MaxEventBytes: 512, EventsPerSecond: 2, MaxPending: 3, ConcurrentQueries: 1, RetentionDays: 7}
	upgraded := plan
	upgraded.Revision = "next"
	upgraded.MaxPending = 4
	dsn := db.address
	dsn.User = url.UserPassword("audit_beta", password)
	service, err := pgxpool.New(ctx, dsn.String())
	if err != nil {
		t.Fatal("application pool")
	}
	defer service.Close()
	l := postgres.Ledger{Pool: service, Space: "beta", Authority: control}
	_, port, err := net.SplitHostPort(dsn.Host)
	if err != nil {
		t.Fatal(err)
	}
	dsn.Host = net.JoinHostPort("host.docker.internal", port)
	key := fixtureKey()
	config, err := json.Marshal(map[string]any{"workspaces": []any{map[string]any{
		"id": "beta", "dsn": dsn.String(), "plan": plan, "approvedPlans": []domain.Plan{upgraded},
		"sources": []any{map[string]any{"id": "approval", "credential": key, "expiresAt": time.Now().Add(time.Hour), "audience": "business-audit-ingest", "actions": []string{"contract.approved"}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	// Use the actual previous binary to create the earlier schema. The
	// native operator connects to the database independently of hosted DNS.
	setup := exec.CommandContext(ctx, env("PREVIOUS_BINARY"), "provision")
	setup.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + input(t, string(config)), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE=" + input(t, db.address.String()), "MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + control.Directory}
	if err := setup.Run(); err != nil {
		t.Fatal("previous schema", err)
	}
	files := map[string][]byte{"config": config}
	for name, envName := range map[string]string{"cert": "MATRIX_TEST_CERT", "private": "MATRIX_TEST_PRIVATE"} {
		files[name], err = os.ReadFile(os.Getenv(envName))
		if err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(db.policies)
	if err != nil || len(entries) != 1 {
		t.Fatal("policy mount")
	}
	filename := entries[0].Name()
	settings := map[string]string{"TEST_POLICY_NAME": filename, "MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS": ":8443"}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(files["cert"]) {
		t.Fatal("tls roots")
	}
	deploy := func(version string, action func(p *productAPI)) {
		t.Helper()
		files["terms"], err = os.ReadFile(filepath.Join(db.policies, filename))
		if err != nil {
			t.Fatal(err)
		}
		saashosting.Exercise(t, ctx, db.team, version, settings, files, func(base, _ string) {
			api := &productAPI{address: strings.TrimPrefix(base, "https://"), client: &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
			defer api.stop()
			for range 60 {
				res, err := api.client.Get(base + "/ready")
				if err == nil {
					res.Body.Close()
					if res.StatusCode == 204 {
						action(api)
						return
					}
				}
				time.Sleep(250 * time.Millisecond)
			}
			t.Fatal("hosted audit readiness")
		})
	}
	event := domain.Event{ID: "evt-42", Actor: "staff", Action: "contract.approved", Target: "contract", OccurredAt: "2026-12-17T01:02:03Z", Outcome: "success", Correlation: "id-42"}
	var digest string
	deploy(previous, func(api *productAPI) {
		receipt := api.post(t, "events", key, event, 200)
		digest, _ = receipt["digest"].(string)
		if len(digest) != 64 || receipt["planRevision"] != "first" {
			t.Fatal("previous receipt")
		}
	})
	op := postgres.Operator{Admin: db.admin, Authority: control}
	if _, err := l.Active(ctx); err == nil {
		t.Fatal("accepted unupgraded schema")
	}
	for range 2 {
		if err := op.Upgrade(ctx, "beta", "audit_beta"); err != nil {
			t.Fatal("upgrade", err)
		}
	}
	if err := l.Check(ctx, plan); err != nil {
		t.Fatal(err)
	}
	deploy(image, func(api *productAPI) {
		if replay := api.post(t, "events", key, event, 200); replay["digest"] != digest {
			t.Fatal("upgrade changed receipt")
		}
		if _, err := usecase.ChangeSubscription(ctx, op, domain.Change{Space: "beta", Expected: 1, Reference: "approved-resize", Action: "resize", Terms: &upgraded}, time.Now, nil); err != nil {
			t.Fatal(err)
		}
		event.ID = "evt-43"
		api.post(t, "events", key, event, 403)
	})
	deploy(image, func(api *productAPI) {
		if receipt := api.post(t, "events", key, event, 200); receipt["planRevision"] != "next" || receipt["sequence"] != float64(2) || receipt["previousDigest"] != digest {
			t.Fatal("lost sequence or changed digest")
		}
		if _, err := usecase.ChangeSubscription(ctx, op, domain.Change{Space: "beta", Expected: 2, Reference: "approved-close", Action: "close"}, time.Now, nil); err != nil {
			t.Fatal(err)
		}
		api.post(t, "events", key, event, 403)
	})
	if _, err := l.Records(ctx, "approval"); err != domain.Denied {
		t.Fatal("reopened after close", err)
	}
	var count int
	var name string
	if err := db.admin.QueryRow(ctx, "SELECT quote_ident(schemaname) FROM pg_tables WHERE tablename='evidence' AND left(schemaname,6)='audit_'").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if err := db.admin.QueryRow(ctx, "SELECT count(*) FROM "+name+".evidence").Scan(&count); err != nil || count != 2 {
		t.Fatal("lost evidence after application exit")
	}
	t.Log("old receipt replayed after upgrade, stale policy denied after resize and close, two records retained")
}
