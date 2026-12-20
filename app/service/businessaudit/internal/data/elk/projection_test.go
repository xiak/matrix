package elk

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

func TestFixedTargetsAndBoundedProtocol(t *testing.T) {
	var called atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Add(1) }))
	defer trap.Close()
	writer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL, http.StatusTemporaryRedirect)
	}))
	defer writer.Close()
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			t.Error("missing restricted identity")
		}
		w.Write([]byte(strings.Repeat("x", 65537)))
	}))
	defer verify.Close()
	c := Config{Input: writer.URL, Search: verify.URL, Index: "matrix-" + strings.Repeat("a", 24) + "-events", Ingest: Access{"matrix", strings.Repeat("a", 32)}, Verify: Access{"verifier", strings.Repeat("b", 32)}}
	for _, mutate := range []func(*Config){
		func(v *Config) { v.Search = "http://api.test:9000" },
		func(v *Config) { v.Input += "/path" },
		func(v *Config) { v.Index = "*" },
		func(v *Config) { v.Verify.Username = "elastic" },
		func(v *Config) { v.Verify.Password = v.Ingest.Password },
		func(v *Config) { v.Input = "https://u:p@api.test:8080" },
	} {
		v := c
		mutate(&v)
		if _, err := New(v); err == nil {
			t.Fatal("invalid profile")
		}
	}
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Send(context.Background(), domain.Record{}); err == nil || called.Load() != 0 {
		t.Fatal("redirect followed")
	}
	if _, ok, err := p.Read(t.Context(), strings.Repeat("a", 64)); ok || err == nil {
		t.Fatal("overlong response")
	}
	if _, _, err := p.Read(t.Context(), "../_security"); err != domain.Invalid {
		t.Fatal("invalid ID")
	}
}

func TestSealedTransitCannotCrossWorkspaces(t *testing.T) {
	event := domain.Event{ID: "e", OccurredAt: "2026-01-02T03:00:00Z", Action: "view", Target: "order", Actor: "clerk", Outcome: "success", Correlation: "c"}
	plan := domain.Plan{Tier: "basic", Revision: "test", RetentionDays: 1, EventsPerDay: 2, EventsPerSecond: 1, MaxPending: 3, MaxEventBytes: 1024, ConcurrentQueries: 1}
	receipt, err := domain.Accept(domain.Source{Space: "one", ID: "source", Actions: []string{"view"}}, plan, domain.Head{}, nil, event, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	record := domain.Record{Receipt: receipt, Event: event}
	id := record.DocumentID()
	q := Shared{Space: "one", Transit: "transit", Key: strings.Repeat("a", 64)}
	e, err := q.seal("one-index", record)
	if err != nil {
		t.Fatal(err)
	}
	again, err := q.seal("one-index", record)
	if err != nil || e.ID != again.ID || e.ID == id || string(e.Record.Sealed) == string(again.Record.Sealed) {
		t.Fatal("unsafe retry")
	}
	if recovered, err := q.open("one-index", id, e); err != nil || recovered != record {
		t.Fatal("open", err)
	}
	other := q
	other.Space = "two"
	if _, err := other.seal("one-index", record); err == nil {
		t.Fatal("cross-space send")
	}
	for _, pair := range []struct {
		cfg         Shared
		target, doc string
	}{{other, "one-index", id}, {q, "two-index", id}, {q, "one-index", strings.Repeat("0", 64)}} {
		if _, err := pair.cfg.open(pair.target, pair.doc, e); err != domain.Corrupt {
			t.Fatal("accepted substituted message")
		}
	}
	e.Record.Sealed[0] ^= 1
	if _, err := q.open("one-index", id, e); err != domain.Corrupt {
		t.Fatal("accepted corrupted payload")
	}
}

func TestEffectiveReaderCannotHaveAnAdditionalGrant(t *testing.T) {
	for _, tc := range []struct {
		rule string
		ok   bool
	}{
		{`{"indices":[{"names":["matrix-aaaaaaaaaaaaaaaaaaaaaaaa-events"],"privileges":["read"]}]}`, true},
		{`{"indices":[{"names":["*"],"privileges":["read"]}]}`, false},
		{`{"indices":[{"names":["matrix-aaaaaaaaaaaaaaaaaaaaaaaa-events","another"],"privileges":["read"]}]}`, false},
		{`{"indices":[{"names":["matrix-aaaaaaaaaaaaaaaaaaaaaaaa-events"],"privileges":["read","create_doc"]}]}`, false},
		{`{"run_as":["*"],"indices":[{"names":["matrix-aaaaaaaaaaaaaaaaaaaaaaaa-events"],"privileges":["read"]}]}`, false},
		{`{"cluster":["manage_security"],"indices":[{"names":["matrix-aaaaaaaaaaaaaaaaaaaaaaaa-events"],"privileges":["read"]}]}`, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, _, _ := r.BasicAuth()
			if user != "reader" || r.URL.Path != "/_security/user/_privileges" {
				t.Error("did not inspect reader credentials")
			}
			_, _ = w.Write([]byte(tc.rule))
		}))
		p, err := New(Config{Input: "https://example.org:443", Search: srv.URL, Index: "matrix-" + strings.Repeat("a", 24) + "-events", Ingest: Access{"matrix", strings.Repeat("a", 32)}, Verify: Access{"reader", strings.Repeat("b", 32)}})
		if err != nil {
			t.Fatal(err)
		}
		if (p.CheckAccess(t.Context(), nil) == nil) != tc.ok {
			t.Error("grant decision", tc.rule)
		}
		p.Close()
		srv.Close()
	}
}

func TestLostSearchWriteResponseRecoversBeforeRemovingTransit(t *testing.T) {
	src := domain.Source{Space: "shop", ID: "order", Actions: []string{"read"}}
	event := domain.Event{ID: "evt", OccurredAt: "2026-01-02T03:00:00Z", Action: "read", Target: "inventory", Actor: "private-employee", Outcome: "success", Correlation: "trace"}
	plan := domain.Plan{Tier: "basic", Revision: "r1", RetentionDays: 30, EventsPerDay: 8, EventsPerSecond: 2, MaxPending: 8, MaxEventBytes: 1024, ConcurrentQueries: 1}
	receipt, err := domain.Accept(src, plan, domain.Head{}, nil, event, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	record := domain.Record{Event: event, Receipt: receipt}
	q := Shared{Space: src.Space, Key: strings.Repeat("a", 64), Transit: "matrix-" + strings.Repeat("b", 24) + "-events", Transfer: Access{"relay", strings.Repeat("c", 32)}, Append: Access{"append", strings.Repeat("d", 32)}}
	index := "matrix-" + strings.Repeat("e", 24) + "-events"
	var transit atomic.Pointer[envelope]
	var exists, read atomic.Bool
	var writes atomic.Int32
	input := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var e envelope
		if bytes.Contains(body, []byte(event.Actor)) || bytes.Contains(body, []byte(`"workspace"`)) || json.Unmarshal(body, &e) != nil || e.ID == record.DocumentID() {
			t.Error("unsealed shared submission")
		}
		transit.Store(&e)
	}))
	defer input.Close()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, _ := r.BasicAuth()
		respond := func(idx, id string, v any) {
			doc := map[string]any{"_index": idx, "_id": id, "found": v != nil}
			if v == nil {
				w.WriteHeader(404)
			} else {
				doc["_source"] = map[string]any{"submission": v}
			}
			_ = json.NewEncoder(w).Encode(doc)
		}
		switch user {
		case "verify":
			if r.Method != "GET" || r.URL.Path != "/"+index+"/_doc/"+record.DocumentID() {
				t.Error("verify escaped index")
			}
			if exists.Load() {
				read.Store(true)
				respond(index, record.DocumentID(), submission{record.DocumentID(), record})
			} else {
				respond(index, record.DocumentID(), nil)
			}
		case "relay":
			e := transit.Load()
			if e == nil || r.URL.Path != "/"+q.Transit+"/_doc/"+e.ID {
				t.Error("unexpected transit access")
				w.WriteHeader(403)
				return
			}
			if r.Method == "DELETE" {
				if !read.Load() {
					t.Error("deleted before confirmation")
				}
				transit.Store(nil)
				_ = json.NewEncoder(w).Encode(map[string]string{"_index": q.Transit, "_id": e.ID, "result": "deleted"})
				return
			}
			respond(q.Transit, e.ID, e)
		case "append":
			if r.Method != "PUT" || r.URL.Path != "/"+index+"/_create/"+record.DocumentID() {
				t.Error("write escaped index")
			}
			var doc struct{ Submission submission }
			if json.NewDecoder(r.Body).Decode(&doc) != nil || doc.Submission.Record != record {
				t.Error("unverified plaintext")
			}
			writes.Add(1)
			exists.Store(true)
			w.WriteHeader(503)
		default:
			t.Error("unexpected privilege")
		}
	}))
	defer search.Close()
	p, err := New(Config{Input: input.URL, Search: search.URL, Index: index, Ingest: Access{"matrix", strings.Repeat("f", 32)}, Verify: Access{"verify", strings.Repeat("1", 32)}, Shared: &q})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Send(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Read(t.Context(), record.DocumentID()); err == nil || transit.Load() == nil {
		t.Fatal("lost response cleared pending transfer")
	}
	actual, ok, err := p.Read(t.Context(), record.DocumentID())
	if err != nil || !ok || actual != record || transit.Load() != nil || writes.Load() != 1 {
		t.Fatal("recovery was not idempotent", err)
	}
}

func TestSharedBatchReconcilesConflictsBeforeDeletingTransit(t *testing.T) {
	src := domain.Source{Space: "shop", ID: "orders", Actions: []string{"read"}}
	plan := domain.Plan{Tier: "professional", Revision: "batch", RetentionDays: 30, EventsPerDay: 8, EventsPerSecond: 2, MaxPending: 8, MaxEventBytes: 1024, ConcurrentQueries: 1}
	q := Shared{Space: src.Space, Key: strings.Repeat("a", 64), Transit: "matrix-" + strings.Repeat("b", 24) + "-events", Transfer: Access{"relay", strings.Repeat("c", 32)}, Append: Access{"append", strings.Repeat("d", 32)}}
	index := "matrix-" + strings.Repeat("e", 24) + "-events"
	var records []domain.Record
	var ids []string

	head := domain.Head{}
	for _, id := range []string{"prior", "unconfirmed"} {
		event := domain.Event{ID: id, OccurredAt: "2026-01-02T03:00:00Z", Action: "read", Target: "item", Actor: "operator", Outcome: "success", Correlation: "trace"}
		r, err := domain.Accept(src, plan, head, nil, event, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		row := domain.Record{Event: event, Receipt: r}
		ids = append(ids, row.DocumentID())
		records = append(records, row)

		head.Sequence, head.Previous = r.Sequence, r.Digest
	}

	key, err := q.groupID(index, ids)
	if err != nil {
		t.Fatal(err)
	}
	g, err := q.group(index, key, records)
	if err != nil {
		t.Fatal(err)
	}
	g.Sealed[0], g.Sealed[1] = g.Sealed[1], g.Sealed[0]
	var forged document
	forged.ID = key
	forged.Source.Submission, _ = json.Marshal(g)
	if q.verifyGroup(index, forged, records) != domain.Corrupt {
		t.Fatal("reordered ciphertext accepted")
	}
	g.Sealed[0], g.Sealed[1] = g.Sealed[1], g.Sealed[0]
	_, aad, aead, err := q.binding(index, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	original := g.Sealed[0]
	formatted, err := json.MarshalIndent(records[0], "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		sealed []byte
		want   error
	}{
		{"truncated", original[:1], domain.Corrupt},
		{"prior formatting", aead.Seal(nil, nil, formatted, aad), nil},
		{"other tenant", original, domain.Corrupt},
		{"unexpected field", aead.Seal(nil, nil, append([]byte(`{"unknown":true,`), formatted[1:]...), aad), domain.Corrupt},
	} {
		check := q
		if tc.name == "other tenant" {
			check.Space = "other"
		}
		g.Sealed[0] = tc.sealed
		forged.Source.Submission, _ = json.Marshal(g)
		if got := check.verifyGroup(index, forged, records); got != tc.want {
			t.Fatal(tc.name, got)
		}
	}
	g.Sealed[0] = original
	// Simulate a restart after the original Logstash delivery. The
	// identity stays the same. Accept only one complete representation.
	old := map[string]any{"documentId": key, "record": map[string]any{"sealed": g.Sealed}}
	forged.Source.Submission, _ = json.Marshal(old)
	if err := q.verifyGroup(index, forged, records); err != nil {
		t.Fatal("pending transfer after upgrade", err)
	}
	for _, invalid := range []any{
		map[string]any{"documentId": key, "record": old["record"], "sealed": g.Sealed},
		map[string]any{"documentId": key, "record": map[string]string{"format": "unknown"}, "sealed": g.Sealed},
		map[string]any{"documentId": key, "record": map[string]any{"sealed": g.Sealed[:1]}},
		map[string]any{"documentId": key, "record": map[string]any{"sealed": [][]byte{g.Sealed[1], g.Sealed[0]}}},
	} {
		forged.Source.Submission, _ = json.Marshal(invalid)
		if q.verifyGroup(index, forged, records) != domain.Corrupt {
			t.Fatal("unverified transit layout")
		}
	}
	raw, _ := json.Marshal(g)
	var mapped struct {
		Record map[string]string `json:"record"`
	}
	if json.Unmarshal(raw, &mapped) != nil || len(mapped.Record) != 1 || mapped.Record["format"] != groupFormat || bytes.Contains(raw, []byte("operator")) {
		t.Fatal("indexed ciphertext or exposed payload")
	}
	var conflict, correct atomic.Bool
	var deletes, requests atomic.Int32
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		user, _, _ := r.BasicAuth()
		type obj = map[string]any
		doc := func(index, id string, v any) obj {
			return obj{"_index": index, "_id": id, "found": v != nil, "_source": obj{"submission": v}}
		}
		respond := func(x obj) { _ = json.NewEncoder(w).Encode(x) }
		switch r.URL.Path {
		case "/" + index + "/_mget":
			if user != "verify" {
				t.Error("verify privilege")
			}
			var found any
			if conflict.Load() {
				rec := records[1]
				if !correct.Load() {
					rec.Event.Actor = "substituted"
				}
				found = submission{ids[1], rec}
			}
			respond(obj{"docs": []obj{doc(index, ids[0], submission{ids[0], records[0]}), doc(index, ids[1], found)}})
		case "/" + q.Transit + "/_mget":
			if r.Header.Get("Accept-Encoding") != "" {
				t.Error("compression on local segmented relay")
			}
			if user != "relay" {
				t.Error("transfer privilege")
			}
			respond(obj{"docs": []obj{doc(q.Transit, key, old)}})
		case "/" + index + "/_bulk":
			b, _ := io.ReadAll(r.Body)
			if user != "append" || !bytes.Contains(b, []byte(`"create"`)) || bytes.Contains(b, []byte(ids[0])) {
				t.Error("unsafe replay")
			}
			conflict.Store(true)
			respond(obj{"items": []obj{{"create": obj{"_index": index, "_id": ids[1], "status": 409}}}})
		case "/" + q.Transit + "/_bulk":
			if user != "relay" || !correct.Load() {
				t.Error("premature removal")
			}
			n := deletes.Add(1)
			var items []obj
			if n > 1 {
				items = append(items, obj{"delete": obj{"_index": q.Transit, "_id": key, "status": 404, "result": "not_found"}})
			}
			respond(obj{"items": items})
		default:
			t.Error("unexpected target")
			w.WriteHeader(403)
		}
	}))
	defer search.Close()
	p, err := NewSegmentProjection(Config{Input: "http://127.0.0.1:3123", Search: search.URL, Index: index, Ingest: Access{"matrix", strings.Repeat("f", 32)}, Verify: Access{"verify", strings.Repeat("1", 32)}, Shared: &q})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	project := func(rows []domain.Record) error {
		verify, err := p.ProjectBatch(t.Context(), rows)
		if err != nil {
			return err
		}
		return verify(t.Context())
	}
	other := records[1]
	other.Receipt.Space = "foreign"
	if err := project([]domain.Record{records[0], other}); err != domain.Denied || requests.Load() != 0 {
		t.Fatal("tenant isolation", err)
	}
	if err := project(records); err != domain.Corrupt || deletes.Load() != 0 {
		t.Fatal("forged duplicate", err)
	}
	correct.Store(true)
	if err := project(records); err == nil || deletes.Load() != 1 {
		t.Fatal("ignored incomplete delete response", err)
	}
	if err := project(records); err != nil || deletes.Load() != 2 {
		t.Fatal("retry", err)
	}
}

func TestPublicationChecksPrefixRegardlessOfSearchOrder(t *testing.T) {
	index := "matrix-" + strings.Repeat("e", 24) + "-events"
	rows := []domain.Record{
		{Receipt: domain.Receipt{Space: "orders", Source: "app", Sequence: 1}},
		{Receipt: domain.Receipt{Space: "orders", Source: "app", Sequence: 2}},
	}
	type obj = map[string]any
	hit := func(i int, target string) obj {
		id := rows[i].DocumentID()
		return obj{"_index": target, "_id": id, "_source": obj{"submission": submission{id, rows[i]}}}
	}
	for _, tc := range []struct {
		name string
		hits []obj
		want int
		err  error
	}{
		{"reverse", []obj{hit(1, index), hit(0, index)}, 2, nil},
		{"gap", []obj{hit(1, index)}, 0, nil},
		{"duplicate", []obj{hit(1, index), hit(1, index)}, 0, domain.Corrupt},
		{"wrong tenant", []obj{hit(0, index), hit(1, "another")}, 0, domain.Corrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + index + "/_search":
					// No hit total, no score and no ordering guarantee.
					_ = json.NewEncoder(w).Encode(obj{"hits": obj{"hits": tc.hits}})
				case "/" + index + "/_count":
					_ = json.NewEncoder(w).Encode(obj{"count": 3})
				default:
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			defer server.Close()
			p := &Projection{client: server.Client(), window: domain.ProjectionLimit, cfg: Config{Index: index, Search: server.URL, Shared: &Shared{}}}
			if n, err := p.Visible(t.Context(), rows); n != tc.want || err != tc.err {
				t.Fatal("invalid verified prefix", n, err)
			}
			if tc.want == len(rows) && p.Complete(t.Context(), int64(len(rows))) != domain.Corrupt {
				t.Fatal("matching page hid an additional indexed record")
			}
		})
	}
}

func TestSubmissionRequiresCompleteIdentityAndClosedSchema(t *testing.T) {
	row := domain.Record{Event: domain.Event{ID: "receipt-1", Actor: "alpha"}, Receipt: domain.Receipt{Sequence: 31, Digest: "verified"}}
	doc := submission{"tenant-doc", row}
	plain, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	formatted, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{plain, formatted} {
		if !exactSubmission(raw, doc.ID, row) || exactSubmission(raw, "other", row) {
			t.Fatal("incorrect document identity")
		}
		wrong := row
		wrong.Receipt.Sequence++
		if exactSubmission(raw, doc.ID, wrong) {
			t.Fatal("changed receipt accepted")
		}
	}
	for _, raw := range []string{
		`{"documentId":"tenant-doc",` + string(plain[1:]),
		`{"unexpected":true,` + string(plain[1:]),
		strings.Replace(string(plain), "alpha", "beta", 1),
		strings.Repeat(" ", 8192) + string(plain),
		string(plain) + "{}",
	} {
		if exactSubmission([]byte(raw), doc.ID, row) {
			t.Fatal("corrupt document accepted")
		}
	}
}
