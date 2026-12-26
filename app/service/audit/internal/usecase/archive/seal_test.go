package archive

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

type memory struct {
	observed        time.Time
	state           State
	publisher       Publisher
	rows            []audit.AuditRecord
	objects         map[string][]byte
	puts            int
	stopBefore      string
	ambiguous, lost bool
	hold            bool
	commit          bool
}

var stopped = errors.New("interrupted")

func (m *memory) Claim(ctx context.Context, _ string, _ d.Binding, reserve func(*State) error) (State, error) {
	var s State
	err := json.Unmarshal(encode(m.state), &s)
	if err != nil {
		return s, err
	}
	fresh := s.Pending == nil
	if err = reserve(&s); err == nil && fresh && s.Pending != nil {
		err = m.Save(ctx, &s, nil)
	}
	return s, err
}
func (m *memory) ObservedAt(_ context.Context) (time.Time, error) {
	if !m.observed.IsZero() {
		return m.observed, nil
	}
	return time.Now(), nil
}
func (m *memory) Records(_ context.Context, first uint64, n int) ([]audit.AuditRecord, error) {
	return m.rows[first-1 : first-1+uint64(n)], nil
}
func (m *memory) Save(_ context.Context, s *State, signed *Signed) error {
	phase := "checkpoint"
	if signed == nil {
		switch {
		case s.Pending.Supplemental.Key != "":
			phase = "repair statement"
		case s.Pending.Manifest.Key != "":
			phase = "manifest"
		default:
			phase = "ciphertext"
		}
	}
	if m.stopBefore == phase {
		m.stopBefore = ""
		return stopped
	}
	m.state = State{}
	if signed != nil {
		m.commit = true
		s.Pending = nil
		s.Existing = signed
		s.Previous = signed
	}
	return json.Unmarshal(encode(s), &m.state)
}
func (m *memory) Target() string { return d.Digest([]byte("target")) }
func (m *memory) Versions(ctx context.Context, key string) ([]string, error) {
	if !m.ambiguous && m.objects[key] == nil && m.state.Pending != nil && m.publisher.Objects != nil {
		publisher := m.publisher
		m.publisher.Objects = nil
		err := publisher.Publish(ctx, m.state.Request.ID, *m.state.Pending)
		m.publisher = publisher
		if err != nil {
			return nil, err
		}
	}
	if m.ambiguous {
		return []string{"older", "newer"}, nil
	}
	if m.objects[key] != nil {
		return []string{"verified-version"}, nil
	}
	return nil, nil
}
func (m *memory) FindOrCreate(_ context.Context, key string, data []byte, _ time.Time) (string, error) {
	if m.ambiguous {
		return "", d.ErrUnproven
	}
	if m.objects[key] != nil {
		return "verified-version", nil
	}
	m.puts++
	m.objects[key] = bytes.Clone(data)
	if m.lost {
		m.lost = false
		return "", stopped
	}
	return "verified-version", nil
}
func (m *memory) Read(_ context.Context, v d.Version) ([]byte, d.Proof, error) {
	if v.ID != "verified-version" {
		return nil, d.Proof{}, d.ErrUnproven
	}
	return m.objects[v.Key], d.Proof{Hold: m.hold, Mode: "COMPLIANCE", Until: time.Now().Add(24 * time.Hour)}, nil
}
func fixture(t *testing.T) (Worker, *memory) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := Custody{make([]byte, 32), pub, priv}
	m := &memory{hold: true, objects: map[string][]byte{}, state: State{Now: now, Request: d.Request{ID: "initial", Kind: "normal", Approval: "accepted", Reason: "routine", Limit: 10, Withhold: []uint64{3, 7}}}}
	w := Worker{Chain: authority.TenantChain("tenant-one"), Binding: d.Binding{Alias: "site", Policy: "regulated", Keys: k.ID(), Target: m.Target(), Epoch: 1, RetainSeconds: 600}, Keys: k, Objects: m, Journal: m}
	c, _ := authority.GenesisCheckpoint(w.Chain)
	for i := 1; i <= 10; i++ {
		e := audit.Event{APIVersion: audit.APIVersion, Kind: "AuditEvent", EventID: audit.EventID(fmt.Sprintf("event-%d", i)), TenantID: "tenant-one",
			Actor: audit.ActorReference{ID: "actor", Type: audit.ActorUser}, IAMDecisionID: "decision", Action: audit.ActionManagedServiceInstallationCreated,
			Target: audit.TargetReference{Kind: audit.TargetServiceInstallation, ID: "mysql-42"}, Result: audit.ResultAccepted, OperationID: "operation", RequestID: "request", CorrelationID: "correlation",
			RequestDigest: "sha256:" + d.Digest(nil), OccurredAt: now.Add(-time.Second)}
		rec, _, err := authority.AppendRecord(c, uint64(i), audit.SourcePaaS, e, now)
		if err != nil {
			t.Fatal(err)
		}
		c.Sequence, c.RecordHash = rec.Sequence, rec.RecordHash
		m.rows = append(m.rows, rec)
	}
	m.publisher = Publisher{Binding: w.Binding, Public: k.Public, Objects: m}
	return w, m
}

func TestInterruptionsReconcileOriginalBytesAndVersion(t *testing.T) {
	for _, phase := range []string{"ciphertext", "lost write response", "manifest", "checkpoint"} {
		w, m := fixture(t)
		m.stopBefore = phase
		m.lost = phase == "lost write response"
		if _, err := w.Run(t.Context(), "initial"); !errors.Is(err, stopped) || m.commit {
			t.Fatalf("stage %s: %v", phase, err)
		}
		s, err := w.Run(t.Context(), "initial")
		if err != nil || m.puts != 2 || m.state.Head.Prefix != 2 || !m.commit {
			t.Fatalf("stage %s: %v", phase, err)
		}
		for _, body := range m.objects {
			if bytes.Contains(body, []byte("mysql-42")) {
				t.Fatal("plaintext disclosure")
			}
		}
		reader := w
		reader.Keys.Signer = nil
		reader.Journal = nil
		if _, err = reader.Restore(t.Context(), []Signed{s}, d.Digest(encode(s)), nil); err != nil {
			t.Fatal(err)
		}
		m.hold = false
		if _, err = reader.Restore(t.Context(), []Signed{s}, d.Digest(encode(s)), nil); !errors.Is(err, d.ErrUnproven) {
			t.Fatal("lost protection", err)
		}
	}
}

func TestRepairDoesNotRewriteOrAuthorizeForeignEvidence(t *testing.T) {
	w, m := fixture(t)
	initial, err := w.Run(t.Context(), "initial")
	if err != nil {
		t.Fatal(err)
	}
	receipts := []Signed{initial}
	for i, seq := range []uint64{3, 7} {
		req := d.Request{ID: fmt.Sprintf("repair%d", seq), Kind: "recovery", Limit: 1, Repair: seq, Reason: "incident", Approval: "ticket"}
		m.state.Request, m.state.Existing = req, nil
		m.commit = false
		m.stopBefore = "checkpoint"
		if i == 0 {
			m.stopBefore = "repair statement"
		}
		if _, err = w.Run(t.Context(), req.ID); !errors.Is(err, stopped) || m.commit {
			t.Fatal(err)
		}
		result, err := w.Run(t.Context(), req.ID)
		if err != nil {
			t.Fatal(err)
		}
		receipts = append(receipts, result)
		h, err := w.Restore(t.Context(), receipts, d.Digest(encode(result)), nil)
		if err != nil || h.High != 10 || h.Prefix != uint64(6+4*i) || m.puts != 5+3*i {
			t.Fatal(h, err)
		}
		if req.Validate(h) == nil {
			t.Fatal("repaired twice")
		}
	}
	reader := w
	reader.Chain = authority.TenantChain("tenant-two")
	if _, err = reader.Restore(t.Context(), receipts, m.state.Head.Link, nil); err == nil {
		t.Fatal("wrong chain")
	}
	reader = w
	reader.Keys.Data = []byte("wrong key")
	if _, err = reader.Restore(t.Context(), receipts, m.state.Head.Link, nil); err == nil {
		t.Fatal("missing key")
	}
	var r Receipt
	if !w.Keys.authentic(initial, &r) {
		t.Fatal("no signature")
	}
	m.objects[r.Batch.Data.Key][0] ^= 1
	if _, err = w.Restore(t.Context(), receipts, m.state.Head.Link, nil); err == nil {
		t.Fatal("altered material")
	}
}

func TestRejectInvalidRowsAndMissingLockBeforeCommit(t *testing.T) {
	w, m := fixture(t)
	m.rows[2].Event.RequestID = "altered"
	if _, err := w.Run(t.Context(), "initial"); err == nil || m.puts != 0 {
		t.Fatal("tampered withheld record accepted")
	}
	w, m = fixture(t)
	m.hold = false
	if _, err := w.Run(t.Context(), "initial"); err == nil || m.commit {
		t.Fatal("accepted an unprotected version")
	}
	m.hold = true
	if _, err := w.Run(t.Context(), "initial"); err != nil || m.puts != 2 {
		t.Fatal(err)
	}
}

type unprotectedManifest struct{ Store }

func (s unprotectedManifest) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	body, proof, err := s.Store.Read(ctx, v)
	if strings.HasSuffix(v.Key, ".manifest") {
		proof.Hold = false
	}
	return body, proof, err
}

func TestTerminalVersionNeedsProofEvenAfterSuccessfulPublication(t *testing.T) {
	w, m := fixture(t)
	w.Objects = unprotectedManifest{m}
	if _, err := w.Run(t.Context(), "initial"); !errors.Is(err, d.ErrUnproven) || m.commit || m.puts != 2 {
		t.Fatalf("manifest without hold: err=%v committed=%v writes=%d", err, m.commit, m.puts)
	}
	w.Objects = m
	if _, err := w.Run(t.Context(), "initial"); err != nil || !m.commit || m.puts != 2 {
		t.Fatalf("retry must prove original versions: err=%v committed=%v writes=%d", err, m.commit, m.puts)
	}
}

// A second read of the data is required after publication, even if
// the previous proof was good and the final manifest is authentic.
type expiredDataProof struct{ *memory }

func (s expiredDataProof) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	body, proof, err := s.memory.Read(ctx, v)
	if strings.HasSuffix(v.Key, ".jsonl.gz.enc") && s.state.Pending != nil && s.state.Pending.Manifest.Key != "" {
		proof.Hold = false
	}
	return body, proof, err
}

func TestFinalDataProofIsRequiredBeforeCommit(t *testing.T) {
	w, m := fixture(t)
	w.Objects = expiredDataProof{m}
	var sample Timing
	ctx := WithTimings(t.Context(), func(v Timing) { sample = v })
	if _, err := w.Run(ctx, "initial"); !errors.Is(err, d.ErrUnproven) || m.commit || m.puts != 2 || sample.Success || sample.Role != "sign" {
		t.Fatalf("data no longer protected: %v, committed=%t, writes=%d", err, m.commit, m.puts)
	}
	w.Objects = m
	if _, err := w.Run(ctx, "initial"); err != nil || !m.commit || m.puts != 2 || !sample.Success {
		t.Fatalf("resume: %v, committed=%t, writes=%d", err, m.commit, m.puts)
	}
}

func TestConflictingVersionsRemainBlockedAfterRestart(t *testing.T) {
	w, m := fixture(t)
	m.ambiguous = true
	for range 2 {
		if _, err := w.Run(t.Context(), "initial"); !errors.Is(err, d.ErrUnproven) || m.commit || m.puts != 0 ||
			m.state.Pending == nil || len(m.state.Pending.Candidates) != 2 {
			t.Fatal("ambiguous reservation was not preserved", err)
		}
		// The disappearance of one or both candidates does not prove
		// which immutable version the first attempt protected.
		m.ambiguous = false
	}
}

func TestInvalidClockAndRollbackDoNotAdvanceCoverage(t *testing.T) {
	w, m := fixture(t)
	m.state.Now = m.state.Now.Add(-time.Hour)
	if _, err := w.Run(t.Context(), "initial"); err == nil || m.commit || m.puts != 0 {
		t.Fatal("expired protection submitted for upload")
	}
	w, m = fixture(t)
	if _, err := w.Run(t.Context(), "initial"); err != nil {
		t.Fatal(err)
	}
	m.state.Request = d.Request{ID: "recover", Kind: "recovery", Reason: "repair", Approval: "proof", Limit: 1, Repair: 3}
	m.state.Existing, m.commit = nil, false
	m.state.Head.Prefix++
	if _, err := w.Run(t.Context(), "recover"); !errors.Is(err, d.ErrConflict) || m.commit || m.puts != 2 {
		t.Fatal("unsigned change to the coverage head accepted", err)
	}
}

func TestPublicationPermitCannotBeRepurposed(t *testing.T) {
	w, m := fixture(t)
	m.ambiguous = true
	if _, err := w.Run(t.Context(), "initial"); err == nil || m.state.Pending == nil {
		t.Fatal("missing pending intent")
	}
	m.ambiguous = false
	pub := m.publisher
	m.publisher = Publisher{}
	original := m.state.Pending
	for _, change := range []func(*Pending){
		func(p *Pending) { p.Permit = nil },
		func(p *Pending) { p.Permit.Signature[0] ^= 1 },
		func(p *Pending) { p.Batch.Data.Key = "other" },
		func(p *Pending) { p.Next[0] ^= 1 },
		func(p *Pending) { p.Batch.Plan.Binding.Alias = "other" },
		func(p *Pending) { p.Batch.Plan.RetainUntil = p.Batch.Plan.RetainUntil.Add(-time.Minute) },
	} {
		var attempt Pending
		if err := json.Unmarshal(encode(original), &attempt); err != nil {
			t.Fatal(err)
		}
		attempt.Candidates = nil
		change(&attempt)
		if pub.Publish(t.Context(), "initial", attempt) == nil || m.puts != 0 {
			t.Fatal("substituted publication")
		}
	}
	original.Candidates = nil
	if pub.Publish(t.Context(), "other", *original) == nil || m.puts != 0 {
		t.Fatal("foreign order")
	}
	if err := pub.Publish(t.Context(), "initial", *original); err != nil {
		t.Fatal(err)
	}
	if err := pub.Publish(t.Context(), "initial", *original); err != nil || m.puts != 1 {
		t.Fatal("duplicate", err)
	}
}

type secondSite struct{ *memory }

func (s secondSite) Target() string { return d.Digest([]byte("standby")) }

func TestReplicaReconcilesInterruptedImportAndPreservesKnownGaps(t *testing.T) {
	w, m := fixture(t)
	ctx := t.Context()
	first, err := w.Run(ctx, "initial")
	if err != nil {
		t.Fatal(err)
	}
	anchor := m.state.Head.Link
	w.Keys.Signer = nil
	w.Journal = nil
	var out bytes.Buffer
	hash, err := w.Backup(ctx, []Signed{first}, anchor, &out)
	if err != nil || hash != d.Digest(out.Bytes()) || bytes.Contains(out.Bytes(), []byte("mysql-42")) {
		t.Fatal("partial or exposed material", err)
	}
	target := secondSite{&memory{objects: map[string][]byte{}, hold: true}}
	importer := w
	importer.Keys.Data = nil
	try := func(raw []byte, expect string) (ReplicaIndex, error) {
		return importer.Import(ctx, target, target.Target(), bytes.NewReader(raw), expect, anchor)
	}
	substituted := bytes.Clone(out.Bytes())
	substituted[len(substituted)-1] ^= 1
	if _, err = try(substituted, hash); err == nil || target.puts != 0 {
		t.Fatal("modified source written")
	}
	if _, err = importer.Import(ctx, target, w.Binding.Target, bytes.NewReader(out.Bytes()), hash, anchor); err == nil || target.puts != 0 {
		t.Fatal("loopback import")
	}
	target.lost = true
	if _, err = try(out.Bytes(), hash); !errors.Is(err, stopped) || target.puts != 1 {
		t.Fatal("missing interrupt", err)
	}
	index, err := try(out.Bytes(), hash)
	if err != nil || target.puts != 2 {
		t.Fatal("duplicate version on restart", err)
	}
	w.Objects = target
	head, err := w.RestoreReplica(ctx, index, target.Target(), anchor, nil)
	if err != nil || head.Prefix != 2 || head.High != 10 || len(head.Gaps) != 2 {
		t.Fatal("unknown range became complete", err)
	}
	target.hold = false
	if _, err = w.RestoreReplica(ctx, index, target.Target(), anchor, nil); err == nil {
		t.Fatal("lost hold accepted")
	}
	target.hold = true
	index.Versions[0].Local = "different"
	if _, err = w.RestoreReplica(ctx, index, target.Target(), anchor, nil); err == nil {
		t.Fatal("wrong replica reference")
	}
}

// Return a transport error independently of application-level rejections.
type testVault struct {
	*memory
	name        string
	unavailable error
}

func site(name string) *testVault {
	return &testVault{memory: &memory{objects: map[string][]byte{}, hold: true}, name: name}
}
func (s *testVault) Target() string { return d.Digest([]byte(s.name)) }
func (s *testVault) Versions(ctx context.Context, key string) ([]string, error) {
	if s.unavailable != nil {
		return nil, s.unavailable
	}
	return s.memory.Versions(ctx, key)
}
func (s *testVault) FindOrCreate(ctx context.Context, key string, data []byte, until time.Time) (string, error) {
	if s.unavailable != nil {
		return "", s.unavailable
	}
	return s.memory.FindOrCreate(ctx, key, data, until)
}
func (s *testVault) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	if s.unavailable != nil {
		return nil, d.Proof{}, s.unavailable
	}
	return s.memory.Read(ctx, v)
}
func (s *testVault) Protection(ctx context.Context, v d.Version) (d.Proof, error) {
	_, proof, err := s.Read(ctx, v)
	return proof, err
}
func (s *testVault) Extend(context.Context, d.Version, time.Time) error { return d.ErrDenied }

func TestMirrorRequiresProofOnEveryReachableSite(t *testing.T) {
	ctx := t.Context()
	a, b := site("a"), site("b")
	m := NewMirror(a, b)
	if m.Target() == NewMirror(b, a).Target() || NewMirror(a, a).Target() != "" {
		t.Fatal("unbound destination")
	}
	payload := []byte("encrypted")
	until := time.Now().Add(time.Hour)
	id, err := m.FindOrCreate(ctx, "sealed", payload, until)
	if err != nil {
		t.Fatal(err)
	}
	v := d.Version{Key: "sealed", Size: len(payload), ID: id, SHA256: d.Digest(payload)}
	if _, _, err = m.Read(ctx, v); err != nil {
		t.Fatal(err)
	}
	b.hold = false
	if _, _, err = m.Read(ctx, v); !errors.Is(err, d.ErrUnproven) {
		t.Fatal("ignored missing hold", err)
	}
	b.hold = true
	b.objects[v.Key] = []byte("tampered!")
	if _, _, err = m.Read(ctx, v); !errors.Is(err, d.ErrConflict) {
		t.Fatal("ignored tampered copy", err)
	}
	b.objects[v.Key] = payload
	b.unavailable = d.ErrDenied
	if _, _, err = m.Read(ctx, v); !errors.Is(err, d.ErrDenied) {
		t.Fatal("failed open after access denial", err)
	}
	b.unavailable = d.ErrOffline
	if raw, proof, err := m.Read(ctx, v); err != nil || v.Check(raw, proof, until) != nil {
		t.Fatal("missing healthy side", err)
	}
	a.unavailable = d.ErrOffline
	if _, _, err = m.Read(ctx, v); !errors.Is(err, d.ErrOffline) {
		t.Fatal("both sites down", err)
	}
	if _, err = m.FindOrCreate(ctx, "new", payload, until); !errors.Is(err, d.ErrOffline) {
		t.Fatal("published without a site", err)
	}
}
func TestMirrorAdoptsLostRepairWithoutRewritingOriginal(t *testing.T) {
	ctx := t.Context()
	a, b := site("a"), site("b")
	a.unavailable = d.ErrOffline
	m := NewMirror(a, b)
	payload := []byte("protected")
	until := time.Now().Add(time.Hour)
	id, err := m.FindOrCreate(ctx, "sealed", payload, until)
	if err != nil {
		t.Fatal(err)
	}
	loc, err := d.ParseLocations(id)
	if err != nil || loc[0] != "" || loc[1] == "" {
		t.Fatal("unconfirmed location", err)
	}
	v := d.Version{Key: "sealed", Size: len(payload), ID: id, SHA256: d.Digest(payload)}
	if err = m.repair(ctx, until, false, v); !errors.Is(err, d.ErrOffline) {
		t.Fatal("advanced over outage", err)
	}
	a.unavailable = nil
	a.lost = true
	if err = m.repair(ctx, until, true, v); !errors.Is(err, stopped) {
		t.Fatal("missing interrupt", err)
	}
	a.lost = false
	if err = m.repair(ctx, until, true, v); err != nil || a.puts != 1 || b.puts != 1 {
		t.Fatal("duplicate repair", err)
	}
	b.unavailable = d.ErrOffline
	raw, proof, err := NewMirror(a, b).Read(ctx, v)
	if err != nil || v.Check(raw, proof, until) != nil {
		t.Fatal("unreadable after reverse failure", err)
	}
	a.ambiguous = true
	if _, _, err = NewMirror(a, b).Read(ctx, v); !errors.Is(err, d.ErrUnproven) {
		t.Fatal("ambiguous repair", err)
	}
}

func TestSurvivorIsProbedWhenBothSitesAreCoolingDown(t *testing.T) {
	a, b := site("a"), site("b")
	pair := NewMirror(a, b)
	raw := []byte("signed")
	until := time.Now().Add(time.Hour)
	id, err := pair.FindOrCreate(t.Context(), "item", raw, until)
	if err != nil {
		t.Fatal(err)
	}
	b.unavailable = d.ErrOffline
	// Both recently returned a transport error. One has already recovered.
	later := time.Now().Add(time.Minute)
	pair.retry[0].Store(&later)
	pair.retry[1].Store(&later)
	data, proof, err := pair.Read(t.Context(), d.Version{Key: "item", ID: id, Size: len(raw), SHA256: d.Digest(raw)})
	if err != nil || !bytes.Equal(data, raw) || !proof.Protects(until) {
		t.Fatal("healthy survivor excluded", err)
	}
}

// A returning host must re-prove the previously written bytes. An existing
// version cannot be treated as a successful delivery merely because it is unique.
func TestPairedPublicationProvesEachCopyAndReusesOnlyIdenticalVersions(t *testing.T) {
	w, _ := fixture(t)
	a, b := site("a"), site("b")
	pair := NewMirror(a, b)
	w.Binding.Target = pair.Target()
	p := Pending{Batch: Manifest{Plan: d.WindowPlan{Binding: w.Binding, Request: d.Request{ID: "batch"}, RetainUntil: time.Now().UTC().Truncate(time.Second).Add(time.Hour)}}}
	raw := []byte("approved ciphertext")
	p.prepare(w.Keys, &p.Batch.Data, raw, "jsonl.gz.enc")
	pub := Publisher{Binding: w.Binding, Public: w.Keys.Public, Objects: pair}
	send := func() error { return pub.Publish(t.Context(), "batch", p) }
	if e := send(); e != nil {
		t.Fatal(e)
	}
	key := p.Batch.Data.Key
	b.objects[key] = bytes.Repeat([]byte("x"), len(raw))
	if e := send(); !errors.Is(e, d.ErrUnproven) {
		t.Fatal("adopted unrelated bytes", e)
	}
	b.objects[key] = raw
	b.hold = false
	if e := send(); !errors.Is(e, d.ErrUnproven) {
		t.Fatal("unprotected delivery", e)
	}
	b.hold = true
	var sample Timing
	ctx := WithTimings(t.Context(), func(v Timing) { sample = v })
	err := pub.Serve(ctx, onePublication{p}, func(context.Context) error { return nil }, nil)
	if !errors.Is(err, stopped) || sample.Role != "publish" || sample.Success || len(sample.Stages) != 2 {
		t.Fatalf("parallel placement and failed notification: %v %+v", err, sample)
	}
	if e := send(); e != nil || a.puts != 1 || b.puts != 1 {
		t.Fatal("repeated publication", e)
	}
}

func TestVerificationUsesSameClockAsSealAndFailsClosedOnSkew(t *testing.T) {
	w, m := fixture(t)
	m.state.Now = time.Now().Add(750 * time.Millisecond).UTC()
	m.observed = m.state.Now.Add(70 * time.Millisecond)
	s, err := w.Run(t.Context(), "initial")
	var r Receipt
	if err != nil || !w.Keys.authentic(s, &r) || !r.Verified.Equal(m.observed) {
		t.Fatalf("failed on a fast authority %v", err)
	}
	for _, shift := range []time.Duration{-6 * time.Second, 6 * time.Second, -time.Millisecond} {
		w, m = fixture(t)
		m.observed = m.state.Now.Add(shift)
		if _, err = w.Run(t.Context(), "initial"); !errors.Is(err, d.ErrUnproven) || m.commit {
			t.Fatalf("accepted skew %v %v", shift, err)
		}
	}
}

// A stalled publication or clock correction must never hold the claim open.
func TestBoundedReservation(t *testing.T) {
	w, m := fixture(t)
	for _, tc := range []struct {
		name   string
		limit  int
		inline bool
	}{
		{"small", 10, true}, {"large", inlineRecords + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := m.state
			s.Request.Limit = tc.limit
			if err := w.reserve(t.Context(), "initial", &s); err != nil || (s.Pending != nil) != tc.inline || len(m.objects) > 0 || m.commit {
				t.Fatalf("reserve: %v, pending=%t", err, s.Pending != nil)
			}
		})
	}
	if _, err := w.Run(t.Context(), "wrong-id"); !errors.Is(err, d.ErrDenied) || m.commit || m.puts != 0 {
		t.Fatal("wrong order id", err)
	}
	m.stopBefore = "ciphertext"
	if _, err := w.Run(t.Context(), "initial"); !errors.Is(err, stopped) || m.state.Pending != nil || m.puts != 0 || m.commit {
		t.Fatal("uncommitted intent became visible", err)
	}
	if _, err := w.Run(t.Context(), "initial"); err != nil || m.puts != 2 || !m.commit {
		t.Fatal(err)
	}
	// A lagging primary must release the reservation before waiting for
	// clock catch-up. A repair still needs a separate supplemental proof.
	m.state.Request = d.Request{ID: "recover", Kind: "recovery", Reason: "repair", Approval: "proof", Limit: 1, Repair: 3}
	m.state.Existing, m.commit = nil, false
	m.state.Now = m.state.Head.Closed.Add(-time.Millisecond)
	m.observed = m.state.Head.Closed.Add(time.Millisecond)
	s := m.state
	if err := w.reserve(t.Context(), "recover", &s); err != nil || s.Pending != nil || m.puts != 2 {
		t.Fatal("prepared before time caught up", err)
	}
	if _, err := w.Run(t.Context(), "recover"); err != nil || !m.commit || m.puts != 5 {
		t.Fatal("repair after clock catch-up", err)
	}
}

type onePublication struct{ pending Pending }

func (q onePublication) Publication(context.Context, bool) (string, Pending, error) {
	return "batch", q.pending, nil
}
func (onePublication) Published(context.Context, *Signed) error          { return stopped }
func (onePublication) Retained(context.Context, uint64) (*Signed, error) { return nil, nil }

func TestTimingDoesNotBecomeAuditEvidence(t *testing.T) {
	w, m := fixture(t)
	var reports []Timing
	ctx := WithTimings(t.Context(), func(v Timing) { reports = append(reports, v) })
	m.stopBefore = "manifest"
	if _, err := w.Run(ctx, "initial"); !errors.Is(err, stopped) || m.commit {
		t.Fatal(err)
	}
	signed, err := w.Run(ctx, "initial")
	if err != nil || !m.commit || m.puts != 2 || len(reports) != 2 || reports[0].Success || !reports[1].Success {
		t.Fatalf("retry %v, reports %+v", err, reports)
	}
	if _, ok := reports[0].Stages["pack"]; !ok {
		t.Fatal("missing preparation")
	}
	if _, ok := reports[1].Stages["pack"]; ok {
		t.Fatal("repacked durable ciphertext")
	}
	if _, ok := reports[1].Stages["verification"]; !ok {
		t.Fatal("missing verification")
	}
	for _, needle := range []string{"tenant-one", "mysql-42", "initial", "accepted", w.Binding.Keys, w.Binding.Target, string(signed.Document)} {
		if bytes.Contains(encode(reports), []byte(needle)) {
			t.Fatal("evidence or identifiers in timing output")
		}
	}
	got, err := w.Run(t.Context(), "initial")
	if err != nil || !bytes.Equal(encode(got), encode(signed)) || len(reports) != 2 {
		t.Fatal("timing changed receipt or escaped attempt")
	}
}

type pendingVersion struct {
	Store
	calls int
	query func(context.Context) ([]string, error)
}

func (s *pendingVersion) Versions(ctx context.Context, key string) ([]string, error) {
	s.calls++
	return s.query(ctx)
}

func TestVersionReconciliationHasBoundedLoadAndDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		store := &pendingVersion{query: func(context.Context) ([]string, error) { return nil, nil }}
		w := Worker{Objects: store}
		if _, err := w.waitVersion(t.Context(), "x", nil); !errors.Is(err, d.ErrUnproven) || time.Since(start) != 20*time.Second || store.calls > 45 {
			t.Fatalf("unbounded missing version: %v calls=%d elapsed=%v", err, store.calls, time.Since(start))
		}
		start = time.Now()
		store.query = func(ctx context.Context) ([]string, error) {
			<-ctx.Done()
			return []string{"late"}, nil
		}
		if ids, err := w.waitVersion(t.Context(), "x", nil); !errors.Is(err, d.ErrUnproven) || ids != nil || time.Since(start) != 20*time.Second {
			t.Fatal("late evidence crossed discovery deadline", ids, err, time.Since(start))
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := w.waitVersion(ctx, "x", nil); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestVersionReconciliationPreservesAmbiguityAndDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		store := &pendingVersion{query: func(context.Context) ([]string, error) {
			if time.Since(start) < 2*time.Second {
				return nil, nil
			}
			return []string{"old", "new"}, nil
		}}
		w := Worker{Objects: store}
		ids, err := w.waitVersion(t.Context(), "x", nil)
		if err != nil || len(ids) != 2 || time.Since(start) > 2500*time.Millisecond || store.calls > 10 {
			t.Fatalf("ambiguous recovery: %v %v, calls=%d", ids, err, store.calls)
		}
		store.calls = 0
		store.query = func(context.Context) ([]string, error) { return nil, d.ErrDenied }
		if _, err = w.waitVersion(t.Context(), "x", nil); !errors.Is(err, d.ErrDenied) || store.calls != 1 {
			t.Fatal("retried failed evidence", err)
		}
	})
}

// Hold the second listing until the first exact read has begun. A global
// list-then-read barrier would exhaust the site's deadline.
type proofSite struct {
	*testVault
	wait, read chan struct{}
	failure    error
	until      time.Time
}

func (s proofSite) Versions(ctx context.Context, key string) ([]string, error) {
	if s.wait != nil {
		select {
		case <-s.wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.testVault.Versions(ctx, key)
}

func (s proofSite) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	if s.read != nil {
		close(s.read)
	}
	if s.failure != nil {
		return nil, d.Proof{}, s.failure
	}
	raw, proof, err := s.testVault.Read(ctx, v)
	if !s.until.IsZero() {
		proof.Until = s.until
	}
	return raw, proof, err
}

func TestConcurrentDiscoveryRequiresEachReachablePrerequisite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*proofSite)
		want   error
	}{
		{"both", func(*proofSite) {}, nil},
		{"denied", func(s *proofSite) { s.failure = d.ErrDenied }, d.ErrDenied},
		{"ambiguous", func(s *proofSite) { s.ambiguous = true }, d.ErrUnproven},
		{"wrong content", func(s *proofSite) { s.objects["data"] = []byte("altered") }, d.ErrUnproven},
		{"hold lost", func(s *proofSite) { s.hold = false }, d.ErrUnproven},
		{"short lock", func(s *proofSite) { s.until = time.Now() }, d.ErrUnproven},
		{"lost read", func(s *proofSite) { s.failure = d.ErrOffline }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready := make(chan struct{})
			a, b := proofSite{testVault: site("a"), read: ready}, proofSite{testVault: site("b"), wait: ready}
			data := []byte("payload")
			a.objects["data"], b.objects["data"] = data, data
			tc.change(&b)
			w := Worker{Objects: NewMirror(a, b)}
			p := &Pending{Permit: &Signed{}, Next: data}
			p.Batch.Plan.RetainUntil = time.Now().Add(time.Hour)
			v := d.Version{Key: "data", Size: len(data), SHA256: d.Digest(data)}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := w.resolveVersion(ctx, &State{Pending: p}, &v, true, nil)
			if !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			if err != nil {
				if v.ID != "" || p.Permit == nil || !bytes.Equal(p.Next, data) {
					t.Fatal("invalid evidence consumed the intent")
				}
				return
			}
			ids, err := d.ParseLocations(v.ID)
			if err != nil || ids[0] == "" || (ids[1] == "") != (b.failure == d.ErrOffline) || p.Next != nil || p.Permit != nil {
				t.Fatal("receipt must contain only proved sites", ids, err)
			}
		})
	}
}

func TestRepairNeverCreatesFromExpiredProof(t *testing.T) {
	a, b := site("a"), site("b")
	body := []byte("preserved")
	a.objects["k"] = body
	expired := time.Now().Add(-time.Minute)
	m := NewMirror(proofSite{testVault: a, until: expired}, b)
	v := d.Version{Key: "k", Size: len(body), SHA256: d.Digest(body), ID: d.Locations{"verified-version", ""}.ID()}
	if err := m.repair(t.Context(), expired, false, v); !errors.Is(err, d.ErrUnproven) || b.puts != 0 {
		t.Fatal("created an unprotected copy", err)
	}
	b.objects["k"] = body
	if err := m.repair(t.Context(), expired, false, v); err != nil || b.puts != 0 {
		t.Fatal("did not adopt an existing protected copy", err)
	}
	b.ambiguous = true
	if err := m.repair(t.Context(), expired, false, v); !errors.Is(err, d.ErrUnproven) {
		t.Fatal("adopted ambiguous evidence", err)
	}
}

func TestOfflineRepairProbesBeforeReadingTheSurvivorAgain(t *testing.T) {
	a, b := site("a"), site("b")
	b.unavailable = d.ErrOffline
	read := make(chan struct{})
	m := NewMirror(proofSite{testVault: a, read: read}, b)
	v := d.Version{Key: "k", Size: 1024, ID: d.Locations{"verified-version", ""}.ID()}
	if err := m.repair(t.Context(), time.Now().Add(time.Hour), true, v); !errors.Is(err, d.ErrOffline) {
		t.Fatal(err)
	}
	select {
	case <-read:
		t.Fatal("reread the survivor while the destination is offline")
	default:
	}
}

type delayedPublication struct {
	Journal
	wake      time.Time
	want      *Signed
	delivered int
}

func (s *delayedPublication) WaitForPublication(ctx context.Context, permit *Signed, limit time.Duration) (bool, error) {
	if s.want != permit {
		return false, d.ErrDenied
	}
	remaining := time.Until(s.wake)
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(min(remaining, limit)):
	}
	if remaining > limit {
		return false, nil
	}
	s.delivered++
	return true, nil
}

func TestLatePublicationInterruptsOnceAndStillRequiresIndependentDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, missing := range []bool{false, true} {
			start := time.Now()
			signal := &delayedPublication{wake: start.Add(2 * time.Second), want: &Signed{}}
			store := &pendingVersion{query: func(context.Context) ([]string, error) {
				if missing || time.Now().Before(signal.wake) {
					return nil, nil
				}
				return []string{"exact"}, nil
			}}
			w := Worker{Objects: store, Journal: signal}
			ids, err := w.waitVersion(t.Context(), "x", signal.want)
			if signal.delivered != 1 || store.calls > 46 {
				t.Fatal("notification amplified lookups", signal.delivered, store.calls)
			}
			if missing {
				if !errors.Is(err, d.ErrUnproven) || ids != nil || time.Since(start) != 20*time.Second {
					t.Fatal("trusted a hint", err, ids)
				}
			} else if err != nil || len(ids) != 1 || ids[0] != "exact" || time.Since(start) != 2*time.Second {
				t.Fatal("missed late publication", err, ids, time.Since(start))
			}
		}
	})
}

// Protect the test writer's map and inject independent errors by object.
type repairTarget struct {
	*testVault
	mu       sync.Mutex
	failures map[string]error
}

func (s *repairTarget) FindOrCreate(ctx context.Context, key string, data []byte, until time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failures[key]; err != nil {
		return "", err
	}
	return s.testVault.FindOrCreate(ctx, key, data, until)
}
func (s *repairTarget) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.testVault.Read(ctx, v)
}

func TestRepairRequiresAllSourcesAndReconcilesPartialDestination(t *testing.T) {
	a, b := site("a"), &repairTarget{testVault: site("b")}
	m := NewMirror(a, b)
	until := time.Now().Add(time.Hour)
	var versions []d.Version
	for _, key := range []string{"data", "manifest", "repair"} {
		body := []byte(key)
		a.objects[key] = body
		versions = append(versions, d.Version{Key: key, ID: d.Locations{"verified-version", ""}.ID(), SHA256: d.Digest(body), Size: len(body)})
	}
	try := func(retry bool) error { return m.repair(t.Context(), until, retry, versions...) }
	a.objects["repair"] = []byte("wrong!")
	if err := try(false); !errors.Is(err, d.ErrUnproven) || b.puts != 0 {
		t.Fatal("started a repair with damaged source", err)
	}
	a.objects["repair"] = []byte("repair")
	b.failures = map[string]error{"data": d.ErrOffline, "manifest": d.ErrDenied, "repair": d.ErrOffline}
	if err := try(false); !errors.Is(err, d.ErrDenied) || b.puts != 0 {
		t.Fatal("transport failure hid a denial", err)
	}
	b.failures = map[string]error{"manifest": d.ErrOffline}
	if err := try(false); !errors.Is(err, d.ErrOffline) || b.puts != 2 {
		t.Fatal("partial publication advanced the receipt", err)
	}
	b.failures = nil
	if err := try(true); err != nil || b.puts != 3 {
		t.Fatal("did not reconcile a partial receipt", err)
	}
	b.objects["manifest"] = []byte("tampered")
	if err := try(true); !errors.Is(err, d.ErrUnproven) || b.puts != 3 {
		t.Fatal("adopted unproven repair", err)
	}
}

type terminalSite struct {
	*testVault
	started, wait        chan struct{}
	dataErr, manifestErr error
}

func (s terminalSite) Versions(ctx context.Context, key string) ([]string, error) {
	if s.wait != nil {
		select {
		case <-s.wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.testVault.Versions(ctx, key)
}

func (s terminalSite) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	if v.Key == "data" {
		if s.started != nil {
			close(s.started)
		}
		if s.dataErr != nil {
			return nil, d.Proof{}, s.dataErr
		}
	} else if s.manifestErr != nil {
		return nil, d.Proof{}, s.manifestErr
	}
	return s.testVault.Read(ctx, v)
}

func TestTerminalProofJoinsOnlyTheCurrentCompletePair(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*terminalSite)
		want   error
	}{
		{"complete", func(*terminalSite) {}, nil},
		{"pending", func(s *terminalSite) { delete(s.objects, "manifest") }, nil},
		{"offline", func(s *terminalSite) { s.dataErr = d.ErrOffline }, nil},
		{"withdrawn hold", func(s *terminalSite) { s.hold = false }, d.ErrUnproven},
		{"wrong data", func(s *terminalSite) { s.objects["data"] = []byte("altered") }, d.ErrUnproven},
		{"wrong manifest", func(s *terminalSite) { s.objects["manifest"] = []byte("bad") }, d.ErrUnproven},
		{"unrelated deadline", func(s *terminalSite) { s.dataErr = d.ErrOffline; s.manifestErr = context.DeadlineExceeded }, context.DeadlineExceeded},
		{"data denied", func(s *terminalSite) { s.dataErr = d.ErrDenied; s.manifestErr = d.ErrOffline }, d.ErrDenied},
		{"manifest denied", func(s *terminalSite) { s.dataErr = d.ErrOffline; s.manifestErr = d.ErrDenied }, d.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _ := fixture(t)
			ready := make(chan struct{})
			a, b := terminalSite{testVault: site("a"), started: ready}, terminalSite{testVault: site("b"), wait: ready}
			body := []byte("payload")
			batch := Manifest{Data: d.Version{Key: "data", ID: d.Locations{"verified-version", "verified-version"}.ID(), SHA256: d.Digest(body), Size: len(body)}}
			batch.Plan.RetainUntil = time.Now().UTC().Add(time.Hour)
			doc := encode(w.Keys.sign(batch))
			manifest := d.Version{Key: "manifest", SHA256: d.Digest(doc), Size: len(doc)}
			for _, s := range []*testVault{a.testVault, b.testVault} {
				s.objects["data"], s.objects["manifest"] = body, doc
			}
			tc.change(&b)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			proof := freshManifestProof{packed: body}
			ids, err := proof.discover(ctx, NewMirror(a, b), w.Keys, batch, manifest)
			if !errors.Is(err, tc.want) || tc.name == "complete" && !bytes.Equal(proof.packed, body) || tc.name != "complete" && proof.packed != nil {
				t.Fatal("wrong terminal evidence", ids, err)
			}
			if tc.name == "pending" && len(ids) != 0 {
				t.Fatal("absent listing counted as a successful publication")
			}
			if tc.name == "offline" && (len(ids) != 1 || ids[0] != (d.Locations{"verified-version", ""}).ID()) {
				t.Fatal("unproven position survived a lost read", ids)
			}
		})
	}
}
