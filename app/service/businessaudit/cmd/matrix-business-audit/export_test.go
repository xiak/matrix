package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

func TestManagedExport(t *testing.T) {
	p := provisionProducts(t)
	app := customer(t)
	a := p.tenant(t, "beta", app.binding("beta").ID())
	r, dir, seed := a.reviewer(t, app.binding("beta"))
	for n := 42; n < 45; n++ {
		a.receive(t, n)
	}
	a.drain(t, 3)
	a.native(t, "POST", "/"+a.cfg.Index+"/_refresh", a.admin, nil, 200)
	ctx := t.Context()
	rows, err := a.ledger.Records(ctx, "approval")
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Seal("beta", "approval", rows, seed); err != nil {
		t.Fatal(err)
	}
	clear(seed)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	exporter := usecase.Exporter{Review: r, Jobs: a.ledger, SigningKey: priv, MaxRecords: 10, Now: time.Now}
	approver := app.issue("beta", "approver")
	user := app.issue("beta", "reader")
	order, err := exporter.Request(ctx, user, domain.Filter{Source: "approval"})
	if err != nil {
		t.Fatal(err)
	}
	if err = exporter.Approve(ctx, approver, order.ID); err != nil {
		t.Fatal(err)
	}
	app.sessions.Delete(user)
	if _, err := exporter.Download(ctx, user, order.ID); err != domain.Denied {
		t.Fatal("revoked session", err)
	}

	handler, err := nethttp.New([]nethttp.Registration{{Credential: fixtureKey(), Audience: "business-audit-ingest", ExpiresAt: time.Now().Add(time.Hour), Intake: a.intake}}, a.ledger.Pool.Ping, map[string]usecase.Reviewer{"beta": r}, map[string]usecase.Exporter{"beta": exporter})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	data, _ := json.Marshal(map[string]string{"publicKey": hex.EncodeToString(pub), "reader": app.issue("beta", "reader"), "approver": approver})
	file := filepath.Join(t.TempDir(), "browser")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	browserCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	browser := exec.CommandContext(browserCtx, "node", "browser.mjs", server.URL+"/", file, os.Getenv("MATRIX_PLAYWRIGHT"))
	browser.Stdout = os.Stdout
	browser.Stderr = os.Stderr
	if err := browser.Run(); err != nil {
		t.Fatal(err)
	}
}
