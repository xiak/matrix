package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/data/exchange"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

// TestDirectIntake targets a freshly provisioned, disposable loopback process.
// It does not require the enterprise identity service or ELK.
func TestDirectIntake(t *testing.T) {
	if env("TEST_DIRECT") != "1" {
		t.Skip("requires a clean, disposable audit process")
	}
	addr := env("LISTEN_ADDRESS")
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatal("loopback required")
	}
	cert, err := os.ReadFile(env("TLS_CERT_FILE"))
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(cert) {
		t.Fatal("test certificate")
	}
	raw, err := os.ReadFile(env("CONFIG_FILE"))
	var cfg struct{ Workspaces []workspace }
	if err != nil || json.Unmarshal(raw, &cfg) != nil || len(cfg.Workspaces) != 2 {
		t.Fatal("two test workspaces required")
	}
	a, b := cfg.Workspaces[0], cfg.Workspaces[1]
	for _, s := range cfg.Workspaces {
		if s.Plan.EventsPerDay != 2 || len(s.Sources) != 1 {
			t.Fatal("two-event daily plan and one source required")
		}
	}
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	type result struct {
		status int
		body   []byte
		retry  string
	}
	send := func(s workspace, path string, payload string) result {
		method := "GET"
		if payload != "" {
			method = "POST"
		}
		req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+"/v1/"+path, strings.NewReader(payload))
		if err != nil {
			return result{}
		}
		req.Header.Set("Authorization", "Bearer "+s.Sources[0].Credential)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return result{}
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if err != nil {
			return result{}
		}
		return result{resp.StatusCode, data, resp.Header.Get("Retry-After")}
	}
	event := domain.Event{ID: "evt-42", OccurredAt: "2026-12-17T01:02:03Z", Actor: "staff-07", Action: "contract.approved", Target: "contract-31", Outcome: "success", Correlation: "approval-8"}
	data, _ := json.Marshal(event)
	input := string(data)
	for _, s := range cfg.Workspaces {
		var u usecase.Usage
		if json.Unmarshal(send(s, "usage", "").body, &u) != nil || u.Space != s.ID || u.Accepted != 0 || u.Remaining != 2 || u.Pending != 0 {
			t.Fatal("workspace must be empty")
		}
	}
	for _, extra := range []string{"workspace", "index", "eventId", "body", "tenantId", "authorization"} {
		if send(a, "events", `{"`+extra+`":"spoof",`+input[1:]).status != 400 {
			t.Fatal(extra)
		}
	}
	// Caller discards the first success response, then resolves by event ID.
	_ = send(a, "events", input)
	first := send(a, "receipts/evt-42", "")
	var receipt domain.Receipt
	if first.status != 200 || json.Unmarshal(first.body, &receipt) != nil || !receipt.Matches(event) || receipt.Space != a.ID || receipt.Sequence != 1 {
		t.Fatal("lost response")
	}
	if send(b, "receipts/evt-42", "").status != 403 || send(a, "events", strings.Replace(input, "staff-07", "staff-01", 1)).status != 409 {
		t.Fatal("foreign read or overwrite")
	}
	other := send(b, "events", input)
	var second domain.Receipt
	if other.status != 200 || json.Unmarshal(other.body, &second) != nil || second.Space != b.ID || second.Digest == receipt.Digest || !second.Matches(event) {
		t.Fatal("independent event")
	}
	results := make(chan result, 2)
	for _, id := range []string{"evt-43", "evt-44"} {
		go func() { results <- send(a, "events", strings.Replace(input, "evt-42", id, 1)) }()
	}
	win, lose := <-results, <-results
	if win.status == 429 {
		win, lose = lose, win
	}
	retry, err := http.ParseTime(lose.retry)
	if win.status != 200 || lose.status != 429 || err != nil || !retry.Equal(receipt.Received.Truncate(24*time.Hour).Add(24*time.Hour)) || bytes.Contains(lose.body, []byte("digest")) {
		t.Fatal("daily limit", win.status, lose.status)
	}
	if replay := send(a, "events", input); replay.status != 200 || !bytes.Equal(first.body, replay.body) {
		t.Fatal("replay changed receipt")
	}
	for i, s := range cfg.Workspaces {
		var u usecase.Usage
		if json.Unmarshal(send(s, "usage", "").body, &u) != nil || u.Accepted != int64(2-i) || u.Remaining != int64(i) || u.Bytes != int64(len(data))*u.Accepted || u.Pending != u.Accepted || u.LastSequence != u.Accepted {
			t.Fatal("incorrect metering", u)
		}
		t.Logf("workspace %s received %d events / %d bytes, %d remaining, %d pending", u.Space, u.Accepted, u.Bytes, u.Remaining, u.Pending)
	}
}

func TestProtectedIntakePinsIndependentSitesAndEachChannel(t *testing.T) {
	p := protection{Role: "edge", Credential: strings.Repeat("01", 32), ExpiresAt: time.Now().Add(time.Hour)}
	c := &p.Contract
	c.Space, c.Source, c.Actions, c.Index = "beta", "contract", []string{"approved"}, "matrix-0123456789abcdef01234567-events"
	c.Policy = domain.RecoveryPolicy{SilenceSeconds: 15, StabilitySeconds: 45}
	c.Plan = domain.Plan{Tier: "basic", Revision: "frozen", RetentionDays: 30, EventsPerSecond: 12, ConcurrentQueries: 1, EventsPerDay: 20, MaxEventBytes: 1024, MaxPending: 16}
	c.Primary = exchange.Site{Host: "east-a", Region: "east"}
	c.Standby = exchange.Site{Host: "west-a", Region: "west"}
	c.Edge = exchange.Site{Host: "gate", Region: "other"}
	p.Links = []exchange.Link{{From: c.Edge, To: c.Primary, Key: strings.Repeat("02", 32), Directory: t.TempDir()}, {From: c.Edge, To: c.Standby, Key: strings.Repeat("03", 32), Directory: t.TempDir()}}
	route, boxes, e := p.channels()
	if e != nil || len(boxes) != 2 || boxes[0].Binding() == boxes[1].Binding() {
		t.Fatal("hidden common relay", e)
	}
	c.Policy.SilenceSeconds++
	changed, _, e := p.channels()
	if e != nil || changed == route {
		t.Fatal("policy substitution")
	}
	for _, modify := range []func(*protection){
		func(b *protection) {
			b.Contract.Standby.Region = b.Contract.Primary.Region
			b.Links[1].To = b.Contract.Standby
		},
		func(b *protection) { b.Links[0].Key = b.Links[1].Key },
		func(b *protection) { b.Links[1].Key = b.Credential },
		func(b *protection) { b.Links[0], b.Links[1] = b.Links[1], b.Links[0] },
		func(b *protection) { b.Links[1].Directory = b.Links[0].Directory },
		func(b *protection) { b.Contract.Primary = b.Contract.Edge },
		func(b *protection) { b.Role = "primary" },
		func(b *protection) { b.Contract.Plan.Tier = "enterprise" },
	} {
		other := p
		other.Links = append([]exchange.Link{}, p.Links...)
		modify(&other)
		if _, _, e := other.channels(); e == nil {
			t.Fatal("unapproved recovery route")
		}
	}
}
