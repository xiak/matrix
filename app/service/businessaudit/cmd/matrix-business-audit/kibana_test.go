package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/xiak/matrix/app/adapter/managedservice/localkibana"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
)

func (p *products) checkView(t *testing.T, tn *tenantFixture, expected int) {
	t.Helper()
	kb, err := localkibana.New(localkibana.Config{
		Root: filepath.Join(p.root, "managed-kibana"), ImageID: os.Getenv("MATRIX_TEST_KB"), EndpointImageID: os.Getenv("MATRIX_TEST_ENDPOINT"),
		ElasticsearchRoot: filepath.Join(p.root, "managed-elasticsearch"), ElasticsearchImageID: os.Getenv("MATRIX_TEST_ES"), Runtime: p.runtime})
	if err != nil {
		t.Fatal(err)
	}
	req := tn.request
	req.InstallationID = tn.id + "-kibana"
	req.OperationID = "open-" + req.InstallationID
	req.OfferingID = "kibana-8.19"
	req.QuotaShape.ID = "kibana-small"
	result := p.ensure(t, kb, req)
	view := *tn
	view.cfg.Search = result.Endpoint
	reader := elk.Access{Username: "view-" + tn.id, Password: fixtureKey()}
	view.native(t, "PUT", "/api/security/role/"+reader.Username, tn.admin, map[string]any{
		"elasticsearch": map[string]any{"indices": []any{map[string]any{"names": []string{tn.cfg.Index}, "privileges": []string{"read", "view_index_metadata"}}}},
		"kibana":        []any{map[string]any{"base": []string{"read"}, "spaces": []string{"default"}}},
	}, 200, 204)
	tn.native(t, "PUT", "/_security/user/"+reader.Username, tn.admin, map[string]any{"roles": []string{reader.Username}, "password": reader.Password}, 200)
	input := map[string]any{"data_view": map[string]string{"title": tn.cfg.Index, "name": "Audit " + tn.id}}
	data := view.native(t, "POST", "/api/data_views/data_view", tn.admin, input, 200)
	var out struct {
		View struct{ ID, Title string } `json:"data_view"`
	}
	if json.Unmarshal(data, &out) != nil || out.View.ID == "" || out.View.Title != tn.cfg.Index {
		t.Fatal("data view")
	}
	path := "/api/data_views/data_view/" + out.View.ID
	value := view.native(t, "GET", path, reader, nil, 200)
	var got struct {
		View struct{ ID, Title string } `json:"data_view"`
	}
	if json.Unmarshal(value, &got) != nil || got.View != out.View {
		t.Fatal("view identity")
	}
	view.native(t, "DELETE", path, reader, nil, 403)
	tn.native(t, "GET", "/unrelated/_count", reader, nil, 403)
	tn.native(t, "POST", "/"+tn.cfg.Index+"/_refresh", tn.admin, nil, 200)
	var count struct{ Count int }
	if json.Unmarshal(tn.native(t, "GET", "/"+got.View.Title+"/_count", reader, nil, 200), &count) != nil || count.Count != expected {
		t.Fatal("independent count mismatch")
	}
	t.Log(tn.id, "restricted Kibana view and independent count", count.Count)
}

func TestAuditKibanaView(t *testing.T) {
	p := provisionProducts(t)
	a := p.tenant(t, "beta")
	for n := 42; n <= 44; n++ {
		a.receive(t, n)
	}
	a.drain(t, 3)
	p.checkView(t, a, 3)
}
