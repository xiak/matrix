package devopsv1

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestEveryDevOpsOpenAPISchemaCompiles(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	for name := range devOpsOpenAPISchemas(t, document) {
		t.Run(name, func(t *testing.T) {
			_ = compileDevOpsOpenAPISchema(t, document, name)
		})
	}
}

func TestRequirementApprovalAndAcceptanceAreSeparateCommands(t *testing.T) {
	doc := loadDevOpsOpenAPI(t)
	schema := compileDevOpsOpenAPISchema(t, doc, "RequirementCommand")
	d := "sha256:" + strings.Repeat("b", 64)
	cmd := map[string]any{"action": "ACCEPT", "reason": "checked quote", "expectedVersion": 2}
	if schema.Validate(cmd) == nil {
		t.Fatal("missing delivery observation")
	}
	cmd["deliveryDigest"] = d
	if err := schema.Validate(cmd); err != nil {
		t.Fatal(err)
	}
	cmd["taskDigest"] = d
	if err := schema.Validate(cmd); err != nil {
		t.Fatal(err)
	}
	cmd["action"] = "APPROVE"
	if schema.Validate(cmd) == nil {
		t.Fatal("approval accepted unrelated evidence")
	}
}

func TestDevOpsExamplesValidateAgainstOpenAPI(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	examples := map[string]string{
		"examples/create-devops-project-request.json":     "CreateDevOpsProjectRequest",
		"examples/devops-project.json":                    "DevOpsProject",
		"examples/create-source-connection-request.json":  "CreateSourceConnectionRequest",
		"examples/update-source-connection-request.json":  "UpdateSourceConnectionRequest",
		"examples/source-connection.json":                 "SourceConnection",
		"examples/create-repository-binding-request.json": "CreateRepositoryBindingRequest",
		"examples/update-repository-binding-request.json": "UpdateRepositoryBindingRequest",
		"examples/repository-binding.json":                "RepositoryBinding",
		"examples/create-pipeline-request.json":           "CreatePipelineRequest",
		"examples/update-pipeline-draft-request.json":     "UpdatePipelineDraftRequest",
		"examples/pipeline.json":                          "Pipeline",
		"examples/pipeline-revision.json":                 "PipelineRevision",
		"examples/pipeline-activation.json":               "PipelineActivation",
		"examples/source-event.json":                      "SourceEvent",
		"examples/pipeline-run.json":                      "PipelineRun",
		"examples/pipeline-run-log-page.json":             "PipelineRunLogPage",
		"examples/readiness.json":                         "Readiness",
		"examples/problem.json":                           "Problem",
	}
	for path, schemaName := range examples {
		t.Run(path, func(t *testing.T) {
			source, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(source))
			if err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
			if err := compileDevOpsOpenAPISchema(t, document, schemaName).Validate(instance); err != nil {
				t.Fatalf("%s does not satisfy %s: %v", path, schemaName, err)
			}
		})
	}
}

func TestPipelineRunLogEndpointIsFixedCursorAndPubliclySanitized(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	paths := document["paths"].(map[string]any)
	operation := paths["/v1/runs/{runId}/logs"].(map[string]any)["get"].(map[string]any)
	parameters := operation["parameters"].([]any)
	queries := map[string]map[string]any{}
	for _, raw := range parameters {
		parameter := raw.(map[string]any)
		if parameter["in"] == "query" && parameter["required"] == false {
			queries[parameter["name"].(string)] = parameter["schema"].(map[string]any)
		}
	}
	if len(parameters) != 4 || len(queries) != 3 ||
		queries["node"]["$ref"] != "#/components/schemas/VerificationNodeKey" ||
		queries["attempt"]["minimum"] != float64(1) || queries["attempt"]["maximum"] != float64(100) {
		t.Fatalf("PipelineRun log parameters = %#v", parameters)
	}
	query := queries["afterSequence"]
	if query["default"] != float64(0) || query["maximum"] != float64(FixedMaxLogBytes) {
		t.Fatalf("PipelineRun log cursor schema = %#v", query)
	}
	schema := compileDevOpsOpenAPISchema(t, document, "PipelineRunLogPage")
	page := loadDevOpsSchemaExample(t, "examples/pipeline-run-log-page.json")
	chunk := page["chunks"].([]any)[0].(map[string]any)
	if err := schema.Validate(page); err != nil {
		t.Fatalf("whole-run log page: %v", err)
	}
	chunk["nodeSequence"] = float64(1)
	chunk["attempt"] = float64(2)
	page["node"] = map[string]any{"task": "GO_TEST", "attempt": float64(2)}
	if err := schema.Validate(page); err != nil {
		t.Fatalf("independent log page: %v", err)
	}
	chunk["step"] = map[string]any{"kind": "SOURCE_FILE_SIZE", "ordinal": float64(4)}
	chunk["nodeId"] = "script-2"
	page["node"] = map[string]any{"task": "SOURCE_FILE_SIZE", "attempt": float64(2), "nodeId": "script-2"}
	if err := schema.Validate(page); err != nil {
		t.Fatal("independent script archive", err)
	}
	for _, field := range []string{"attempt", "nodeId", "nodeSequence"} {
		before := chunk[field]
		delete(chunk, field)
		if schema.Validate(page) == nil {
			t.Fatal("script archive omitted", field)
		}
		chunk[field] = before
	}
	chunk["executionId"] = "sha256:" + strings.Repeat("f", 64)
	if err := schema.Validate(page); err == nil {
		t.Fatal("executor identity crossed the public PipelineRun log schema")
	}
}

func TestScriptReceiptIsKeyedByItsInstance(t *testing.T) {
	s := compileDevOpsOpenAPISchema(t, loadDevOpsOpenAPI(t), "CheckTaskTiming")
	digest := "sha256:" + strings.Repeat("a", 64)
	stamp := "2026-12-29T02:00:00Z"
	proof := map[string]any{"task": map[string]any{"id": "SOURCE_FILE_SIZE", "version": 1}, "nodeId": "script-2",
		"planDigest": digest, "toolchainImageDigest": Go126OfflineToolchainImageDigest, "sourceArchiveDigest": digest, "contentDigest": digest}
	timing := map[string]any{"stage": "VERIFY", "attempt": 1, "reclaimed": false, "startedAt": stamp,
		"nodeTimings": map[string]any{"script-2": map[string]any{"reservedAt": stamp, "settledAt": stamp, "elapsedUs": 0}},
		"nodeStates":  map[string]any{"script-2": "PASSED"}, "nodeReceipts": map[string]any{"script-2": proof}}
	if err := s.Validate(timing); err != nil {
		t.Fatal("script confirmation", err)
	}
	proof["nodeId"] = "script-1"
	if s.Validate(timing) == nil {
		t.Fatal("accepted sibling proof")
	}
	delete(proof, "nodeId")
	if s.Validate(timing) == nil {
		t.Fatal("missing instance")
	}
}

func TestLogStreamSchemaSupportsExactSelectionAndWholeRun(t *testing.T) {
	doc := loadDevOpsOpenAPI(t)
	op := doc["paths"].(map[string]any)["/v1/runs/{runId}/log-stream"].(map[string]any)["get"].(map[string]any)
	params := op["parameters"].([]any)
	var names []string
	for _, raw := range params {
		p := raw.(map[string]any)
		if p["in"] == "query" && p["required"] == false {
			names = append(names, p["name"].(string))
		}
	}
	if strings.Join(names, ",") != "node,attempt" {
		t.Fatalf("stream selection %v", names)
	}
	content := op["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)
	devOpsOpenAPISchemas(t, doc)["LogFrame"] = content["application/x-ndjson"].(map[string]any)["schema"]
	schema := compileDevOpsOpenAPISchema(t, doc, "LogFrame")
	page := loadDevOpsSchemaExample(t, "examples/pipeline-run-log-page.json")
	for _, f := range []map[string]any{
		{"type": "INSIGHT", "runId": page["runId"], "stage": "VERIFY", "source": "MATRIX", "format": "MARKDOWN", "markdown": "### Check", "state": "VERIFYING", "observedAt": page["readAt"], "throughSequence": 0},
		{"type": "END", "runId": page["runId"], "reason": "COMPLETE", "nextSequence": 0},
	} {
		if err := schema.Validate(f); err != nil {
			t.Fatal(err)
		}
		f["node"] = map[string]any{"task": "GO_TEST", "attempt": 2}
		if err := schema.Validate(f); err != nil {
			t.Fatal(err)
		}
		f["node"] = map[string]any{"task": "GO_TEST"}
		if err := schema.Validate(f); err == nil {
			t.Fatal("missing attempt")
		}
	}
}

func TestRepositorySourceShowsOnlyPublicProductAndIdentity(t *testing.T) {
	schema := compileDevOpsOpenAPISchema(t, loadDevOpsOpenAPI(t), "RepositorySource")
	item := map[string]any{"id": "team-git", "name": "checkout"}
	if schema.Validate(item) == nil {
		t.Fatal("accepted a missing provider")
	}
	for _, provider := range []string{"GIT", "GITLAB"} {
		item["provider"] = provider
		if err := schema.Validate(item); err != nil {
			t.Fatal(err)
		}
	}
	for _, field := range []string{"endpointOrigin", "adapterId", "fetchCredentialRef", "projectId"} {
		item[field] = "internal"
		if schema.Validate(item) == nil {
			t.Fatalf("accepted %s in the public directory", field)
		}
		delete(item, field)
	}
	item["provider"] = "JIRA"
	if schema.Validate(item) == nil {
		t.Fatal("accepted a non-repository provider")
	}
}

func TestGitLabAuthorizationIsAnExplicitClosedCommand(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	schema := compileDevOpsOpenAPISchema(t, document, "GitLabAccountRequest")
	for _, m := range []map[string]any{
		{"action": "EXCHANGE"}, {"action": "AUTHORIZE", "state": strings.Repeat("f", 64)}, {"action": "STATUS", "projectId": "other"},
		{"action": "DISCONNECT", "actor": "bob"}, {"action": "STATUS", "accessToken": "unused"},
	} {
		if schema.Validate(m) == nil {
			t.Fatalf("accepted unexpected authority or missing exchange %v", m["action"])
		}
	}
	if e := schema.Validate(map[string]any{"action": "EXCHANGE", "state": strings.Repeat("b", 64), "code": strings.Repeat("c", 42)}); e != nil {
		t.Fatal(e)
	}
	reply := compileDevOpsOpenAPISchema(t, document, "GitLabAccount")
	if reply.Validate(map[string]any{"status": "LINKED"}) == nil || reply.Validate(map[string]any{"status": "UNLINKED", "username": "old"}) == nil {
		t.Fatal("accepted incomplete or stale account")
	}
}

func TestDevOpsSchemasRejectAuthorityAndTrustedProfileDrift(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	createSchema := compileDevOpsOpenAPISchema(t, document, "CreatePipelineRequest")
	request := loadDevOpsSchemaExample(t, "examples/create-pipeline-request.json")
	request["tenantId"] = "organization-forged"
	if err := createSchema.Validate(request); err == nil {
		t.Fatal("caller-supplied tenant authority passed schema validation")
	}

	connectionSchema := compileDevOpsOpenAPISchema(t, document, "CreateSourceConnectionRequest")
	connection := loadDevOpsSchemaExample(t, "examples/create-source-connection-request.json")
	config := connection["spec"].(map[string]any)
	delete(config, "webhookSecretRef")
	delete(config, "reportCredentialRef")
	if connectionSchema.Validate(connection) == nil {
		t.Fatal("source schema accepted missing webhook and reporting identities")
	}
	config["adapterId"] = string(GitLabAdapterID)
	if err := connectionSchema.Validate(connection); err != nil {
		t.Fatalf("GitLab configuration rejected: %v", err)
	}
	config["gitLabAccess"] = GitLabPersonal
	if connectionSchema.Validate(connection) == nil {
		t.Fatal("allowed personal access without a declared application")
	}
	config["gitLabOAuthRef"] = "operator-app"
	if err := connectionSchema.Validate(connection); err != nil {
		t.Fatal("rejected personal access", err)
	}
	config["webhookSecretRef"] = "unused"
	if connectionSchema.Validate(connection) == nil {
		t.Fatal("GitLab schema accepted a webhook credential")
	}
	delete(config, "webhookSecretRef")
	config["endpointOrigin"] = "https://localhost"
	if err := connectionSchema.Validate(connection); err == nil {
		t.Fatal("loopback source endpoint passed schema validation")
	}
	connectionResourceSchema := compileDevOpsOpenAPISchema(t, document, "SourceConnection")
	connectionResource := loadDevOpsSchemaExample(t, "examples/source-connection.json")
	connectionResource["status"].(map[string]any)["reason"] = "OBSERVED"
	if err := connectionResourceSchema.Validate(connectionResource); err == nil {
		t.Fatal("mismatched source health reason passed schema validation")
	}

	bindingSchema := compileDevOpsOpenAPISchema(t, document, "CreateRepositoryBindingRequest")
	binding := loadDevOpsSchemaExample(t, "examples/create-repository-binding-request.json")
	binding["spec"].(map[string]any)["trustedDefaultBranch"] = "feature/../main"
	if err := bindingSchema.Validate(binding); err == nil {
		t.Fatal("unsafe trusted branch passed schema validation")
	}
	bindingResourceSchema := compileDevOpsOpenAPISchema(t, document, "RepositoryBinding")
	bindingResource := loadDevOpsSchemaExample(t, "examples/repository-binding.json")
	bindingResource["status"].(map[string]any)["reason"] = "OBSERVED"
	if err := bindingResourceSchema.Validate(bindingResource); err == nil {
		t.Fatal("mismatched repository health reason passed schema validation")
	}

	revisionSchema := compileDevOpsOpenAPISchema(t, document, "PipelineRevision")
	revision := loadDevOpsSchemaExample(t, "examples/pipeline-revision.json")
	revision["spec"].(map[string]any)["toolchainImageDigest"] = "sha256:" + strings.Repeat("f", 64)
	if err := revisionSchema.Validate(revision); err == nil {
		t.Fatal("unapproved toolchain passed schema validation")
	}

	revision = loadDevOpsSchemaExample(t, "examples/pipeline-revision.json")
	revision["spec"].(map[string]any)["repositoryBindingDigest"] = "sha256:" + strings.Repeat("f", 64)
	if err := revisionSchema.Validate(revision); err != nil {
		// The schema can validate digest shape but only executable validation can
		// bind it to a stored RepositoryBinding snapshot.
		t.Fatalf("well-formed repository binding digest rejected by schema: %v", err)
	}

	revision = loadDevOpsSchemaExample(t, "examples/pipeline-revision.json")
	steps := revision["spec"].(map[string]any)["steps"].([]any)
	steps[0], steps[1] = steps[1], steps[0]
	if err := revisionSchema.Validate(revision); err == nil {
		t.Fatal("reordered verification steps passed schema validation")
	}

	revision = loadDevOpsSchemaExample(t, "examples/pipeline-revision.json")
	revision["spec"].(map[string]any)["limits"].(map[string]any)["processLimit"] = float64(257)
	if err := revisionSchema.Validate(revision); err == nil {
		t.Fatal("changed execution limit passed schema validation")
	}

	eventSchema := compileDevOpsOpenAPISchema(t, document, "SourceEvent")
	event := loadDevOpsSchemaExample(t, "examples/source-event.json")
	event["spec"].(map[string]any)["change"].(map[string]any)["headCommit"] = strings.Repeat("A", 40)
	if err := eventSchema.Validate(event); err == nil {
		t.Fatal("uppercase Git object ID passed schema validation")
	}

	runSchema := compileDevOpsOpenAPISchema(t, document, "PipelineRun")
	run := loadDevOpsSchemaExample(t, "examples/pipeline-run.json")
	run["inputDigest"] = "sha256:" + strings.Repeat("e", 64)
	if err := runSchema.Validate(run); err != nil {
		// JSON Schema can constrain digest shape, while executable validation
		// binds the digest to the complete immutable input.
		t.Fatalf("well-formed changed run input digest rejected by schema: %v", err)
	}

	run = loadDevOpsSchemaExample(t, "examples/pipeline-run.json")
	run["status"].(map[string]any)["resourceVersion"] = float64(2)
	if err := runSchema.Validate(run); err == nil {
		t.Fatal("queued run with changed resource version passed schema validation")
	}
}

func TestVerificationGraphContractAndCompilerAgree(t *testing.T) {
	doc := loadDevOpsOpenAPI(t)
	schema := compileDevOpsOpenAPISchema(t, doc, "PipelineDraftSpec")
	revisionSchema := compileDevOpsOpenAPISchema(t, doc, "PipelineRevisionSpec")
	test, vet := SourceTaskVersions()[0], SourceTaskVersions()[1]
	node := func(task TaskVersion, needs ...string) VerificationNode {
		return VerificationNode{Task: task, Needs: append([]string{}, needs...)}
	}
	a, b := node(test), node(vet)
	makeDraft := func(nodes ...VerificationNode) PipelineDraftSpec {
		d := validDraftSpec()
		d.VerificationProfile = VerificationGo126OfflineDAGV1
		d.VerificationGraph = &VerificationGraph{Nodes: nodes}
		return d
	}
	check := func(d PipelineDraftSpec, valid bool) {
		t.Helper()
		encoded, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var raw any
		if err = json.Unmarshal(encoded, &raw); err != nil {
			t.Fatal(err)
		}
		if e := ValidatePipelineDraftSpec(d); (e == nil) != valid {
			t.Fatalf("validation %v: %s", e, encoded)
		}
		if e := schema.Validate(raw); (e == nil) != valid {
			t.Fatalf("contract %v: %s", e, encoded)
		}
		r := validRevisionSpec()
		r.VerificationProfile, r.VerificationGraph = d.VerificationProfile, d.VerificationGraph
		encoded, err = json.Marshal(r)
		if err != nil || json.Unmarshal(encoded, &raw) != nil {
			t.Fatal("encode revision")
		}
		if e := ValidatePipelineRevisionSpec(r); (e == nil) != valid {
			t.Fatalf("revision validation %v: %s", e, encoded)
		}
		if e := revisionSchema.Validate(raw); (e == nil) != valid {
			t.Fatalf("revision schema %v: %s", e, encoded)
		}
	}
	script := VerificationNode{NodeID: "script-1", Task: FileSizeTask(), Script: &FileSizeParameters{
		ScriptDigest: FileSizeScriptDigest, FileSet: "ALL", MaxFileKiB: 1,
	}, Needs: []string{}}
	check(makeDraft(a, b, script), true)
	check(makeDraft(node(test, "script-1", "GO_VET"), b, script), true)
	check(makeDraft(a, b, script, script), false)
	missingParams := script
	missingParams.Script = nil
	check(makeDraft(a, b, missingParams), false)
	parallel := makeDraft(a, b)
	reversed := makeDraft(b, a)
	serial := makeDraft(a, node(vet, test.ID))
	vetFirst := makeDraft(node(test, vet.ID), b)
	for _, d := range []PipelineDraftSpec{validDraftSpec(), parallel, reversed, serial, vetFirst} {
		check(d, true)
	}
	fixedGraph := makeDraft(a, b)
	fixedGraph.VerificationProfile = VerificationGo126OfflineV1
	absent := makeDraft(a, b)
	absent.VerificationGraph = nil
	for _, d := range []PipelineDraftSpec{fixedGraph, absent, makeDraft(), makeDraft(a), makeDraft(a, a), makeDraft(a, b, b),
		makeDraft(node(test, test.ID), b), makeDraft(a, node(vet, "MISSING")), makeDraft(a, node(vet, test.ID, test.ID)), makeDraft(node(test, vet.ID), node(vet, test.ID)),
		makeDraft(VerificationNode{Task: test}, b), makeDraft(node(TaskVersion{ID: test.ID, Version: 2}), b), makeDraft(a, node(TaskVersion{ID: "PLAN_REVIEW", Version: 1}))} {
		check(d, false)
	}
	activation := validPipelineActivation(t)
	r := &activation.Revision
	r.Spec.VerificationProfile, r.Spec.VerificationGraph = parallel.VerificationProfile, parallel.VerificationGraph
	r.ContentDigest = PipelineRevisionSpecDigest(r.Spec)
	r.ID, _ = PipelineRevisionID(r.Scope, r.PipelineID, r.Revision, r.ContentDigest)
	activation.Pipeline.ActiveRevision.ID, activation.Pipeline.ActiveRevision.ContentDigest = r.ID, r.ContentDigest
	activation.Pipeline.Draft = PipelineDraft{Spec: reversed, ContentDigest: PipelineDraftSpecDigest(reversed)}
	if err := ValidatePipelineActivation(activation); err != nil {
		t.Fatal(err)
	}
	activation.Pipeline.Draft = PipelineDraft{Spec: serial, ContentDigest: PipelineDraftSpecDigest(serial)}
	if ValidatePipelineActivation(activation) == nil || ValidateActiveRevision(activation.Pipeline, *r) != nil {
		t.Fatal("a later draft may differ, an activation cannot")
	}
	r.Spec.VerificationGraph = serial.VerificationGraph
	if ValidatePipelineRevision(*r) == nil {
		t.Fatal("dependency change retained revision identity")
	}
	plans := map[string]bool{}
	drafts := map[string]bool{}
	for _, tc := range []struct {
		draft PipelineDraftSpec
		waves [][]string
	}{
		{reversed, [][]string{{test.ID, vet.ID}}}, {serial, [][]string{{test.ID}, {vet.ID}}}, {vetFirst, [][]string{{vet.ID}, {test.ID}}},
	} {
		plan, err := CompileVerificationGraph(*tc.draft.VerificationGraph)
		if err != nil || plan.Checkout != ResolveCheckout(false) || plan.Checkout != (PipelineRevisionSpec{}).Checkout() || !reflect.DeepEqual(plan.Waves, tc.waves) || plan.Graph.Nodes[0].Task != test || ValidateDigest("plan", plan.PlanDigest) != nil || plan.Limits != FixedVerificationLimits() || plan.ToolchainImageDigest != Go126OfflineToolchainImageDigest {
			t.Fatalf("wrong plan %#v %v", plan, err)
		}
		plans[plan.PlanDigest] = true
		drafts[PipelineDraftSpecDigest(tc.draft)] = true
	}
	p, _ := CompileVerificationGraph(*parallel.VerificationGraph)
	trial := parallel
	trial.VerificationGraph = &VerificationGraph{MergeCandidate: true, Nodes: parallel.VerificationGraph.Nodes}
	combined, err := CompileVerificationGraph(*trial.VerificationGraph)
	if err != nil || combined.Checkout != ResolveCheckout(true) || combined.Checkout.Mode != CheckoutMergeCandidate || !combined.Graph.MergeCandidate || combined.PlanDigest == p.PlanDigest || PipelineDraftSpecDigest(trial) == PipelineDraftSpecDigest(parallel) {
		t.Fatal("trial input must change immutable identity", err)
	}

	if len(plans) != 3 || len(drafts) != 3 || !plans[p.PlanDigest] || !drafts[PipelineDraftSpecDigest(parallel)] || drafts[PipelineDraftSpecDigest(validDraftSpec())] {
		t.Fatal("node order changed the digest or a dependency did not")
	}
}

func TestReviewedScriptsCompileByInstance(t *testing.T) {
	schema := compileDevOpsOpenAPISchema(t, loadDevOpsOpenAPI(t), "VerificationGraph")
	script := func(id string, needs ...string) VerificationNode {
		return VerificationNode{Task: FileSizeTask(), NodeID: id, Script: &FileSizeParameters{
			ScriptDigest: FileSizeScriptDigest, FileSet: "GO", MaxFileKiB: MaxFileKiB,
		}, Needs: append([]string{}, needs...)}
	}
	tasks := SourceTaskVersions()
	a := VerificationNode{Task: tasks[0], Needs: []string{"script-4", "script-2"}}
	b := VerificationNode{Task: tasks[1], Needs: []string{"GO_TEST"}}
	graph := VerificationGraph{Nodes: []VerificationNode{
		script("script-4"), b, script("script-3"), a, script("script-1", "GO_VET"), script("script-2"),
	}}
	validate := func(g VerificationGraph) error {
		t.Helper()
		data, err := json.Marshal(g)
		var raw any
		if err != nil || json.Unmarshal(data, &raw) != nil {
			t.Fatal("invalid graph encoding")
		}
		return schema.Validate(raw)
	}
	if err := validate(graph); err != nil {
		t.Fatal(err)
	}
	plan, err := CompileVerificationGraph(graph)
	want := [][]string{{"script-2", "script-3", "script-4"}, {"GO_TEST"}, {"GO_VET"}, {"script-1"}}
	if err != nil || !reflect.DeepEqual(plan.Waves, want) || plan.ReservationDigestV1() != "" {
		t.Fatalf("incorrect mixed-graph schedule %v, %v", plan.Waves, err)
	}
	a.Needs[0], a.Needs[1] = a.Needs[1], a.Needs[0]
	graph.Nodes[0], graph.Nodes[1] = graph.Nodes[1], graph.Nodes[0]
	if reordered, err := CompileVerificationGraph(graph); err != nil || !reflect.DeepEqual(plan, reordered) {
		t.Fatal("presentation order changed the plan")
	}
	graph.Nodes[1].Script.MaxFileKiB = 1
	if next, err := CompileVerificationGraph(graph); err != nil || next.PlanDigest == plan.PlanDigest ||
		plan.Graph.Nodes[5].Script.MaxFileKiB != MaxFileKiB {
		t.Fatal("file limit must be frozen independently per instance")
	}
	graph.Nodes[1].Script.MaxFileKiB = MaxFileKiB
	graph.Nodes[1].Script.FileSet = "ALL"
	if next, err := CompileVerificationGraph(graph); err != nil || next.PlanDigest == plan.PlanDigest ||
		plan.Graph.Nodes[5].Script.FileSet != "GO" {
		t.Fatal("file selection must be part of the frozen plan")
	}
	for name, edit := range map[string]func(*VerificationNode){
		"missing id":         func(n *VerificationNode) { n.NodeID = "" },
		"bad id":             func(n *VerificationNode) { n.NodeID = "script-0" },
		"reused id":          func(n *VerificationNode) { n.NodeID = "script-2" },
		"unknown version":    func(n *VerificationNode) { n.Task.Version++ },
		"missing parameters": func(n *VerificationNode) { n.Script = nil },
		"other script":       func(n *VerificationNode) { n.Script.ScriptDigest = "sha256:" + strings.Repeat("1", 64) },
		"unknown selector":   func(n *VerificationNode) { n.Script.FileSet = "*.go" },
		"empty bound":        func(n *VerificationNode) { n.Script.MaxFileKiB = 0 },
		"large bound":        func(n *VerificationNode) { n.Script.MaxFileKiB++ },
		"duplicate edge":     func(n *VerificationNode) { n.Needs = []string{"script-2", "script-2"} },
		"not a script":       func(n *VerificationNode) { n.Task = tasks[0] },
	} {
		n := script("script-4")
		edit(&n)
		graph.Nodes[1] = n
		if _, err := CompileVerificationGraph(graph); err == nil || validate(graph) == nil {
			t.Errorf("invalid preview accepted: %s", name)
		}
	}
	for _, needs := range [][]string{{"GO_VET"}, {"script-4"}, {"script-1"}} {
		graph.Nodes[1] = script("script-4", needs...)
		if _, err := CompileVerificationGraph(graph); err == nil {
			t.Errorf("cycle through %v", needs)
		}
	}
	graph.Nodes = graph.Nodes[:5]
	graph.Nodes[1] = script("script-4")
	if _, err := CompileVerificationGraph(graph); err == nil {
		t.Fatal("missing dependency")
	}
}

func TestPipelineActivationEndpointAcceptsNoCallerBody(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	paths := document["paths"].(map[string]any)
	operation := paths["/v1/pipelines/{pipelineId}/activate"].(map[string]any)["post"].(map[string]any)
	if _, found := operation["requestBody"]; found {
		t.Fatal("Pipeline activation unexpectedly accepts caller-controlled content")
	}
	parameters := operation["parameters"].([]any)
	want := map[string]bool{
		"#/components/parameters/IdempotencyKey": false,
		"#/components/parameters/IfMatch":        false,
	}
	for _, raw := range parameters {
		parameter := raw.(map[string]any)
		if reference, ok := parameter["$ref"].(string); ok {
			if _, tracked := want[reference]; tracked {
				want[reference] = true
			}
		}
	}
	for reference, found := range want {
		if !found {
			t.Errorf("activation is missing %s", reference)
		}
	}
}

func TestPipelineRunCancellationEndpointAcceptsNoCallerBodyAndRequiresGuards(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	paths := document["paths"].(map[string]any)
	operation := paths["/v1/runs/{runId}/cancel"].(map[string]any)["post"].(map[string]any)
	if _, found := operation["requestBody"]; found {
		t.Fatal("PipelineRun cancellation unexpectedly accepts caller-controlled content")
	}
	parameters := operation["parameters"].([]any)
	if len(parameters) != 3 || parameters[0].(map[string]any)["name"] != "runId" ||
		parameters[1].(map[string]any)["$ref"] != "#/components/parameters/IdempotencyKey" ||
		parameters[2].(map[string]any)["$ref"] != "#/components/parameters/IfMatch" {
		t.Fatalf("PipelineRun cancellation parameters = %#v", parameters)
	}
	if _, found := paths["/v1/runs/{runId}"].(map[string]any)["get"]; !found {
		t.Fatal("PipelineRun read operation is missing")
	}
}

func TestPipelineRunReplaySchemaAndEndpointSealTheManualCause(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	runSchema := compileDevOpsOpenAPISchema(t, document, "PipelineRun")
	run := loadDevOpsSchemaExample(t, "examples/pipeline-run.json")
	run["replay"] = map[string]any{
		"sourceRunId": "pipeline-run-" + strings.Repeat("8", 48),
		"commandId":   "operation-" + strings.Repeat("9", 64),
		"requestedBy": map[string]any{
			"kind": string(SubjectUser), "id": "user-replay",
		},
	}
	if err := runSchema.Validate(run); err != nil {
		t.Fatalf("valid replay cause rejected by schema: %v", err)
	}
	run["replay"].(map[string]any)["sourceRunId"] = "pipeline-run-forged"
	if err := runSchema.Validate(run); err == nil {
		t.Fatal("noncanonical replay source passed schema validation")
	}

	paths := document["paths"].(map[string]any)
	operation := paths["/v1/runs/{runId}/replay"].(map[string]any)["post"].(map[string]any)
	if _, found := operation["requestBody"]; found {
		t.Fatal("PipelineRun replay unexpectedly accepts caller-controlled content")
	}
	parameters := operation["parameters"].([]any)
	if len(parameters) != 3 || parameters[0].(map[string]any)["name"] != "runId" ||
		parameters[1].(map[string]any)["$ref"] != "#/components/parameters/IdempotencyKey" ||
		parameters[2].(map[string]any)["$ref"] != "#/components/parameters/IfMatch" {
		t.Fatalf("PipelineRun replay parameters = %#v", parameters)
	}
	pathSchema := parameters[0].(map[string]any)["schema"].(map[string]any)
	if pathSchema["pattern"] != `^pipeline-run-[0-9a-f]{48}$` {
		t.Fatalf("PipelineRun replay path schema = %#v", pathSchema)
	}
	responses := operation["responses"].(map[string]any)
	created := responses["201"].(map[string]any)
	headers := created["headers"].(map[string]any)
	if headers["ETag"] == nil || headers["Location"] == nil {
		t.Fatalf("PipelineRun replay responses = %#v", responses)
	}
	tooManyRequests := responses["429"].(map[string]any)
	retryHeaders := tooManyRequests["headers"].(map[string]any)
	if retryHeaders["Retry-After"].(map[string]any)["$ref"] != "#/components/headers/RetryAfter" {
		t.Fatalf("PipelineRun replay 429 response = %#v", tooManyRequests)
	}
}

func TestPipelineRevisionReadBindsParentPipelineAndReadinessIsAnonymous(t *testing.T) {
	document := loadDevOpsOpenAPI(t)
	paths := document["paths"].(map[string]any)
	if _, legacy := paths["/v1/pipeline-revisions/{pipelineRevisionId}"]; legacy {
		t.Fatal("unscoped Pipeline revision route remains in the v1 contract")
	}
	operation := paths["/v1/pipelines/{pipelineId}/revisions/{pipelineRevisionId}"].(map[string]any)["get"].(map[string]any)
	parameters := operation["parameters"].([]any)
	if len(parameters) != 2 || parameters[0].(map[string]any)["name"] != "pipelineId" ||
		parameters[1].(map[string]any)["name"] != "pipelineRevisionId" {
		t.Fatalf("Pipeline revision parameters = %#v", parameters)
	}
	readiness := paths["/ready"].(map[string]any)["get"].(map[string]any)
	security, found := readiness["security"].([]any)
	if !found || len(security) != 0 {
		t.Fatalf("readiness security = %#v", readiness["security"])
	}
}

func TestProblemSchemaBindsCodeToHTTPStatus(t *testing.T) {
	schema := compileDevOpsOpenAPISchema(t, loadDevOpsOpenAPI(t), "Problem")
	problem := loadDevOpsSchemaExample(t, "examples/problem.json")
	problem["status"] = float64(409)
	if err := schema.Validate(problem); err == nil {
		t.Fatal("precondition error with conflict status passed schema validation")
	}
}

func TestDevOpsOpenAPIContainsNoProviderOrExecutorImplementation(t *testing.T) {
	encoded, err := json.Marshal(loadDevOpsOpenAPI(t))
	if err != nil {
		t.Fatalf("encode OpenAPI: %v", err)
	}
	normalized := strings.ToLower(string(encoded))
	for _, forbidden := range []string{"gitea", "jenkins", "prow", "docker", "gvisor", "runsc"} {
		if strings.Contains(normalized, forbidden) {
			t.Errorf("provider-neutral OpenAPI contains implementation term %q", forbidden)
		}
	}
}
