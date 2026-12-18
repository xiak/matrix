package authorityprocess

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func (h *auditHost) participants() []*auditHost {
	if h.moved != nil {
		return []*auditHost{h, h.moved}
	}
	return []*auditHost{h}
}

type movementTrial struct {
	primary        *auditHost
	route          map[string]string
	search         chan chan struct{}
	reader, writer string
}

// Fault only the target search response, after the actual managed Logstash
// and Elasticsearch accepted the copy. No staging index is mocked.
func (m *movementTrial) prepare(t *testing.T, c *commercialTrial, ws map[string]any, account string, pair tls.Certificate, v *auditSubscriber) []string {
	type doc = map[string]any
	for k := range c.status(t, standbyPool).Reservations {
		v.reservation = k
	}
	target := m.primary.cluster
	target.native(t, "PUT", target.es, "/"+v.index, doc{"settings": map[string]int{"number_of_shards": 1, "number_of_replicas": 0}, "mappings": doc{"dynamic": false, "properties": doc{"submission": doc{"properties": doc{"record": doc{"type": "flattened"}, "documentId": doc{"type": "keyword"}}}}}})
	target.views(t, []auditSubscriber{{tier: "moved", index: v.index}})
	m.search = make(chan chan struct{})
	m.reader, m.writer = testSecret(), testSecret()
	key, transit := testSecret(), testSecret()
	u, err := url.Parse(target.es)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+v.index+"/_search" {
			n := calls.Add(1)
			if n <= 2 {
				gate := make(chan struct{})
				select {
				case m.search <- gate:
				case <-r.Context().Done():
					return
				}
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
				if n == 1 {
					http.Error(w, "target unavailable", 503)
					return
				}
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ws["relocation"] = doc{"reservation": v.reservation, "from": standbyPool, "to": "business-audit", "projection": doc{
		"index": v.index, "input": trialRelay(t, account, target.ls, pair), "search": trialRelay(t, account, srv.URL, pair),
		"ingest": doc{"username": "matrix", "password": target.writer},
		"verify": target.grantIndex(t, "read-moved", m.reader, v.index, "read"),
		"shared": doc{"space": v.space, "key": key, "transit": target.index, "transfer": target.grantIndex(t, "move-transit", transit, target.index, "read", "delete"), "append": target.grantIndex(t, "add-moved", m.writer, v.index, "create_doc")},
	}}
	return []string{key, transit, m.reader, m.writer}
}

func (c *commercialTrial) exerciseMovement(t *testing.T, ctx context.Context, root, dir string, spare *spareStack, h, second *auditHost) int {
	v, a := second.tenants[0], h.tenants[0]
	high := c.window(t, "burst", nil, h, second)
	c.exit(t, h, c.other)
	var resident func() json.RawMessage
	sites := []*auditHost{h, second}
	retained := 0
	if predictiveTrial() {
		m := c.transfer
		spare.worker.stop()
		*spare = startStandby(t, ctx, root, dir, second.team, m.route)
		receipt := second.api.call(t, v.source, "receipts/event-001", nil, 200)
		probes := 0
		start := time.Now()
		deadline := start.Add(4 * time.Minute)
		probe := func() {
			if time.Now().After(deadline) {
				t.Fatal("migration timeout", c.status(t, standbyPool).Phase, c.status(t, standbyPool).LastMove)
			}
			assertAuthorityProcessRunning(t, "relocation", spare.worker)
			if !bytes.Equal(receipt, second.api.call(t, v.source, "receipts/event-001", nil, 200)) {
				t.Fatal("receipt changed")
			}
			h.api.call(t, a.source, "usage", nil, 200)
			probes++
		}
		for attempt := range 2 {
			waiting := true
			for waiting {
				probe()
				select {
				case gate := <-m.search:
					second.send(t, v)
					close(gate)
					waiting = false
				case <-time.After(200 * time.Millisecond):
				}
			}
			for {
				probe()
				state := c.status(t, standbyPool)
				if !state.Moving {
					if attempt == 0 {
						if state.LastMove != "aborted" || state.Phase != "ready" || state.Current.Members != 1 || state.Hosting || c.status(t, "business-audit").Current.Members != 1 {
							t.Fatal("rollback lost reservation")
						}
						time.Sleep(6 * time.Second)
						second.confirm(t)
						t.Logf("MOVE rollback=target503 sourceConfirmed=%d probes=%d", second.sent[v.space], probes)
					} else if state.LastMove != "committed" || state.Current.Members != 0 || !state.Hosting || c.status(t, "business-audit").Current.Members != 2 {
						t.Fatal("not consolidated")
					}
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
		second.cluster = h.cluster
		h.moved = second
		resident = second.resident
		sites = sites[:1]
		second.send(t, v)
		for c.status(t, standbyPool).Phase != "parked" {
			probe()
			time.Sleep(250 * time.Millisecond)
		}
		spare.wait(t, c, "parked")
		second.confirm(t)
		h.confirm(t)
		h.cluster.restricted(t, "GET", "/"+v.index+"/_search", "read-moved", m.reader, nil, 200)
		h.cluster.restricted(t, "GET", "/"+a.index+"/_search", "read-moved", m.reader, nil, 403)
		h.cluster.restricted(t, "GET", "/"+v.index+"/_search", "read-"+a.tier, a.verify, nil, 403)
		h.cluster.restricted(t, "PUT", "/"+a.index+"/_create/probe", "add-moved", m.writer, map[string]string{"probe": "wrong"}, 403)
		second.api.call(t, a.source, "usage", nil, 403)
		h.api.call(t, v.source, "usage", nil, 403)
		t.Logf("MOVE committed source=parked reads=%d errors=0 seconds=%.2f targetConfirmed=%d crossTenant=denied", 2*probes, time.Since(start).Seconds(), second.sent[v.space])
	} else {
		for range 3 {
			second.send(t, v)
			time.Sleep(3 * time.Second)
		}
		second.confirm(t)
	}
	c.window(t, "calibration", resident, sites...)
	low := c.window(t, "settled", resident, sites...)
	high()
	low()
	if predictiveTrial() {
		second.close(v)
		const key = "studies/business-audit/releases"
		req := map[string]any{"version": c.status(t, "business-audit").Version, "reservation": v.reservation}
		c.api.call(t, second.team.credential, key, req, 403)
		c.api.call(t, h.team.credential, key, req, 204)
		if c.status(t, standbyPool).Hosting {
			t.Fatal("orphaned app")
		}
		c.api.call(t, c.overflow.key, "quotes/trial-business-audit/confirm", map[string]string{"fingerprint": v.revision}, 409)
		h.moved = nil
		// The source may still have delivered the event accepted during the
		// last copy. It must keep every receipt verified before that copy.
		retained = 3
	} else {
		retained = second.sent[v.space]
		c.exit(t, second, c.overflow)
		spare.wait(t, c, "parked")
	}
	low()
	return retained
}
