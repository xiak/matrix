package managedserviceonboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	compose "github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localelasticsearch"
	"github.com/xiak/matrix/app/adapter/managedservice/locallogstash"
)

func TestManagedLogstashOutput(t *testing.T) {
	if os.Getenv("MATRIX_TEST_LS") == "" {
		t.Skip("requires local pinned Logstash, Elasticsearch and product endpoint test images")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	tenant := "connection-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	r := compose.NewLocalRuntime()
	ep := os.Getenv("MATRIX_TEST_ENDPOINT")
	esCfg := InstallationConfig{Root: filepath.Join(root, "managed-elasticsearch"), ImageID: os.Getenv("MATRIX_TEST_ES"), EndpointImageID: ep, Runtime: r, Request: requestFor("elasticsearch")}
	esCfg.Request.TenantID = tenant
	es, err := localelasticsearch.New(localelasticsearch.Config{Root: esCfg.Root, ImageID: esCfg.ImageID, EndpointImageID: ep, Runtime: r})
	if err != nil {
		t.Fatal(err)
	}
	clean := true
	registerCleanup(t, es, esCfg.Request, &clean)
	e := ensureElasticsearch(t, ctx, es, esCfg, r)
	t.Log("Elasticsearch ready")
	pw := readSecret(t, filepath.Join(projectFor(esCfg).Directory, "elasticsearch-password"))
	defer clear(pw)
	lsCfg := InstallationConfig{Root: filepath.Join(root, "managed-logstash"), ImageID: os.Getenv("MATRIX_TEST_LS"), EndpointImageID: ep, Runtime: r, Request: requestFor("logstash")}
	lsCfg.Request.TenantID = tenant
	lsCfg.Request.Elasticsearch = &adapterv1.ElasticsearchDependency{InstallationID: esCfg.Request.InstallationID, ResourceVersion: 1, RegionID: esCfg.Request.RegionID, EngineVersion: esCfg.Request.EngineVersion}
	config := locallogstash.Config{Root: lsCfg.Root, ImageID: lsCfg.ImageID, EndpointImageID: ep, Runtime: r, ElasticsearchRoot: esCfg.Root, ElasticsearchImageID: esCfg.ImageID}
	ls, err := locallogstash.New(config)
	if err != nil {
		t.Fatal(err)
	}
	registerCleanup(t, ls, lsCfg.Request, &clean)
	result, err := ls.Ensure(ctx, lsCfg.Request)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("Logstash target probe succeeded")
	project := projectFor(lsCfg)
	input := readSecret(t, filepath.Join(project.Directory, "logstash-secret"))
	defer clear(input)
	writer := readSecret(t, filepath.Join(project.Directory, "logstash-writer"))
	defer clear(writer)
	digest := sha256.Sum256(writer)
	name := "matrix-output-" + hex.EncodeToString(digest[:16])
	path := "/" + locallogstash.Index(tenant, lsCfg.Request.InstallationID)
	key := strings.Repeat("a", 64)
	value := map[string]any{"documentId": key, "record": map[string]string{"event": "original"}}
	send := func() {
		t.Helper()
		if code, _ := callHTTP(t, "POST", result.Endpoint+"/", "matrix", input, value); code != 200 {
			t.Fatalf("send %d", code)
		}
	}
	if code, _ := callHTTP(t, "POST", result.Endpoint+"/", "matrix", writer, value); code != 401 {
		t.Fatal("wrong input credential accepted", code)
	}
	send()
	read := func() bool {
		code, body := callHTTP(t, "GET", e.Endpoint+path+"/_doc/"+key, "elastic", pw, nil)
		return code == 200 && bytes.Contains(body, []byte("original")) && !bytes.Contains(body, []byte("replacement"))
	}
	await(t, ctx, "exact output", read)
	value["record"] = map[string]string{"event": "replacement"}
	send()
	for _, v := range []struct {
		method, url string
		payload     any
	}{
		{"GET", path + "/_doc/" + key, nil},
		{"POST", path + "/_doc/" + key, value},
		{"POST", "/foreign/_create/" + key, value},
		{"DELETE", path, nil},
	} {
		if code, _ := callHTTP(t, v.method, e.Endpoint+v.url, name, writer, v.payload); code != 403 {
			t.Fatalf("writer exceeded grant %s %d", v.method, code)
		}
	}
	if !read() {
		t.Fatal("event overwritten")
	}
	wrong := deletionFor(lsCfg.Request)
	wrong.Elasticsearch = nil
	if ls.Delete(ctx, wrong) == nil {
		t.Fatal("unbound delete permitted")
	}
	replay, err := ls.Ensure(ctx, lsCfg.Request)
	if err != nil || replay != result || !read() {
		t.Fatal("failed recovery", err)
	}
	deleteAndProve(t, ctx, ls, lsCfg.Request, project, r)
	if code, _ := callHTTP(t, "GET", e.Endpoint+"/_security/_authenticate", name, writer, nil); code != 401 || !read() {
		t.Fatal("grant not revoked or data lost", code)
	}
	t.Log("bounded permissions, replay, disconnect and retained record verified")
}

func TestLogstashFileContinuity(t *testing.T) {
	if os.Getenv("MATRIX_TEST_LS") == "" {
		t.Skip("requires pinned Logstash and endpoint test images")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	runtime := compose.NewLocalRuntime()
	c := InstallationConfig{Root: filepath.Join(root, "managed-logstash"), ImageID: os.Getenv("MATRIX_TEST_LS"), EndpointImageID: os.Getenv("MATRIX_TEST_ENDPOINT"), Runtime: runtime, Request: requestFor("logstash")}
	c.Request.TenantID = "file-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	before, err := newLogstash(c)
	if err != nil {
		t.Fatal(err)
	}
	clean := true
	registerCleanup(t, before, c.Request, &clean)
	result, err := before.Ensure(ctx, c.Request)
	if err != nil {
		t.Fatal(err)
	}
	project := projectFor(c)
	secret := readSecret(t, filepath.Join(project.Directory, "logstash-secret"))
	defer clear(secret)
	file := filepath.Join(project.Directory, "data", "events.jsonl")
	assertLogstashWrite(t, ctx, result.Endpoint, secret, file, "file-output-before")
	after, err := locallogstash.New(locallogstash.Config{Root: c.Root, ImageID: c.ImageID, Runtime: runtime, EndpointImageID: c.EndpointImageID, ElasticsearchRoot: filepath.Join(root, "managed-elasticsearch"), ElasticsearchImageID: os.Getenv("MATRIX_TEST_ES")})
	if err != nil {
		t.Fatal(err)
	}
	switchMode := c.Request
	switchMode.Elasticsearch = &adapterv1.ElasticsearchDependency{InstallationID: "target", ResourceVersion: 1, EngineVersion: c.Request.EngineVersion, RegionID: c.Request.RegionID}
	if _, err := after.Ensure(ctx, switchMode); err == nil {
		t.Fatal("silently replaced existing file output")
	}
	replay, err := after.Ensure(ctx, c.Request)
	if err != nil || replay != result {
		t.Fatal("file profile changed", err)
	}
	assertLogstashWrite(t, ctx, result.Endpoint, secret, file, "file-output-after")
	data, err := os.ReadFile(file)
	if err != nil || !bytes.Contains(data, []byte("file-output-before")) {
		t.Fatal("lost data")
	}
	if _, err := os.Lstat(filepath.Join(project.Directory, "logstash-writer")); !os.IsNotExist(err) {
		t.Fatal("standalone input received output grant")
	}
	deleteAndProve(t, ctx, after, c.Request, project, runtime)
}
