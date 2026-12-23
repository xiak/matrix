package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWriterTopology(t *testing.T) {
	cfg := WriterTopology{Scope: "notice", ClusterID: "18446744073709551615"}
	for _, site := range []string{"a", "b", "c"} {
		cfg.Members = append(cfg.Members, WriterMember{site, "region-" + site, site + ":5432", "https://" + site})
	}
	open := func(c WriterTopology, opts string) bool {
		w, e := OpenWriters(t.Context(), "postgres://app@a/db?"+opts, c)
		if e != nil {
			return false
		}
		w.Close()
		return true
	}
	if !open(cfg, "sslmode=verify-full") {
		t.Fatal("valid deployment denied")
	}
	for _, opts := range []string{"sslmode=disable", "sslmode=prefer", "sslmode=require", "sslmode=verify-full&pool_min_conns=2"} {
		if open(cfg, opts) {
			t.Fatal("unsafe connection", opts)
		}
	}
	for _, mutate := range []func(*WriterTopology){
		func(v *WriterTopology) { v.ClusterID = "0" },
		func(v *WriterTopology) { v.Scope = "../untrusted" },
		func(v *WriterTopology) { v.Members = v.Members[:2] },
		func(v *WriterTopology) { v.Members[1].Name = "a" },
		func(v *WriterTopology) { v.Members[1].Region = "region-a" },
		func(v *WriterTopology) { v.Members[1].Postgres = "/tmp:5432" },
		func(v *WriterTopology) { v.Members[1].Postgres = "A:5432" },
		func(v *WriterTopology) { v.Members[1].Directory = "https://A:443" },
		func(v *WriterTopology) { v.Members[1].Directory = "http://b" },
		func(v *WriterTopology) { v.Members[1].Directory = "https://guest:pass@b" },
		func(v *WriterTopology) { v.Members[1].Directory = "https://b/path" },
	} {
		bad := cfg
		bad.Members = append([]WriterMember(nil), cfg.Members...)
		mutate(&bad)
		if open(bad, "sslmode=verify-full") {
			t.Fatal("invalid topology accepted", bad)
		}
	}
}

func TestLeaseProof(t *testing.T) {
	key := []byte("/service/notice/leader")
	var calls atomic.Int64
	var answer atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		expected, _ := json.Marshal(map[string][]byte{"key": key})
		if r.Method != http.MethodPost || string(raw) != string(expected) {
			t.Error("unexpected directory request")
		}
		switch r.URL.Path {
		case "/offline":
			w.WriteHeader(503)
		case "/leader":
			io.WriteString(w, answer.Load().(string))
		case "/fallback":
			calls.Add(1)
		case "/redirect":
			http.Redirect(w, r, "/fallback", 307)
		default:
			t.Error("unexpected path")
		}
	}))
	defer server.Close()
	w := &Writers{client: server.Client(), key: key, cluster: "99", pools: map[string]*pgxpool.Pool{"a": {}, "b": {}}, endpoints: []string{server.URL + "/offline", server.URL + "/leader", server.URL + "/fallback"}}
	w.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	db := Database{writers: w}
	proof := func(name, k string, revision, lease int) string {
		entry, _ := json.Marshal(map[string]any{"key": []byte(k), "value": []byte(name), "lease": fmt.Sprint(lease), "mod_revision": fmt.Sprint(revision)})
		return fmt.Sprintf(`{"header":{"cluster_id":"99","revision":"8"},"kvs":[%s]}`, entry)
	}
	live := proof("a", string(key), 7, 31)
	answer.Store(live)
	p, l, err := db.primary(t.Context())
	if err != nil || p != w.pools["a"] || db.confirm(t.Context(), l) != nil {
		t.Fatal("could not reach proven writer", err)
	}
	for _, v := range []string{"{}", strings.Replace(live, "99", "999", 1), proof("a", "wrong", 7, 31), proof("a", string(key), 7, 0), proof("a", string(key), 9, 31), proof("outside", string(key), 7, 31), strings.Replace(live, "{", `{"more":true,`, 1), strings.Repeat(" ", 16384) + live} {
		answer.Store(v)
		if _, err := w.resolve(t.Context()); !errors.Is(err, noWriter) {
			t.Fatal("invalid lease accepted")
		}
	}
	for _, v := range []string{proof("b", string(key), 8, 32), proof("a", string(key), 7, 32), proof("a", string(key), 8, 31)} {
		answer.Store(v)
		if db.confirm(t.Context(), l) == nil {
			t.Fatal("changed ownership accepted")
		}
	}
	answer.Store(proof("b", string(key), 8, 32))
	if p, _, e := db.primary(t.Context()); e != nil || p != w.pools["b"] {
		t.Fatal("did not change writer")
	}
	w.endpoints[1] = server.URL + "/redirect"
	if _, e := w.resolve(t.Context()); e == nil || calls.Load() != 0 {
		t.Fatal("bypassed negative proof or followed redirect")
	}
}
