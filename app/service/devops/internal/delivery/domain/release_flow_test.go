package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func releaseGraph() ReleaseGraph {
	return ReleaseGraph{
		Nodes: []ReleaseNode{{ID: "a", Kind: "VERIFY", Pipeline: "freight"}, {ID: "b", Kind: "VERIFY", Pipeline: "tax"}, {ID: "retry", Kind: "CONDITION", Condition: "HAS_RETRY"}, {ID: "human", Kind: "APPROVAL"}, {ID: "stop", Kind: "STOP"}, {ID: "launch", Kind: "RELEASE"}},
		Edges: []ReleaseEdge{{From: "a", To: "retry"}, {From: "b", To: "retry"}, {From: "retry", To: "human", On: "FALSE"}, {From: "retry", To: "stop", On: "TRUE"}, {From: "human", To: "launch"}},
	}
}

func TestReleaseGraphRequiresEveryRepositoryAndReviewOnEveryPath(t *testing.T) {
	for label, mutate := range map[string]func(*ReleaseGraph){
		"cycle":             func(g *ReleaseGraph) { g.Edges = append(g.Edges, ReleaseEdge{From: "launch", To: "a"}) },
		"skip review":       func(g *ReleaseGraph) { g.Edges[3].To = "launch" },
		"skip join":         func(g *ReleaseGraph) { g.Edges[1].To = "human" },
		"missing predicate": func(g *ReleaseGraph) { g.Edges = slices.Delete(g.Edges, 3, 4) },
		"duplicate branch":  func(g *ReleaseGraph) { g.Edges[3].On = "FALSE" },
		"hidden root":       func(g *ReleaseGraph) { g.Nodes = append(g.Nodes, ReleaseNode{Kind: "APPROVAL", ID: "extra"}) },
		"missing root":      func(g *ReleaseGraph) { g.Nodes[0].Pipeline = "" },
		"same pipeline":     func(g *ReleaseGraph) { g.Nodes[0].Pipeline = "tax" },
		"arbitrary script":  func(g *ReleaseGraph) { g.Nodes[2].Condition = "shell" },
		"invalid position":  func(g *ReleaseGraph) { g.Nodes[2].X = 4097 },
		"duplicate node":    func(g *ReleaseGraph) { g.Nodes[2].ID = "b" },
		"dangling":          func(g *ReleaseGraph) { g.Edges[0].To = "unknown" },
	} {
		t.Run(label, func(t *testing.T) {
			g := releaseGraph()
			mutate(&g)
			if !errors.Is(g.Validate(true), ErrInvalidFlow) {
				t.Fatal("activated invalid graph")
			}
		})
	}
	g := releaseGraph()
	g.Edges = []ReleaseEdge{}
	if g.Validate(false) != nil || g.Validate(true) == nil {
		t.Fatal("draft and active requirements conflated")
	}
	g = releaseGraph()
	g.Nodes[4].Kind = "APPROVAL"
	g.Edges = append(g.Edges, ReleaseEdge{From: "stop", To: "launch"})
	if g.Validate(true) != nil {
		t.Fatal("separate conditional approvals rejected")
	}
	g.Nodes = []ReleaseNode{g.Nodes[0], g.Nodes[1], g.Nodes[3], g.Nodes[5]}
	g.Edges = []ReleaseEdge{{From: "a", To: "human"}, {From: "b", To: "human"}, {From: "human", To: "launch"}}
	if g.Validate(true) != nil {
		t.Fatal("unconditional human join rejected")
	}
}

func TestReleaseRequiresFreshSignedCandidatesAndDistinctHumanApproval(t *testing.T) {
	f := ReleaseFlow{Project: "shop", State: "EMPTY"}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	graph := releaseGraph()
	var members []ReleaseMember
	var inputs []ReleaseInput
	for _, id := range graph.Pipelines() {
		m := ReleaseMember{Pipeline: id, Repository: "team/" + string(id), SourceID: string(id), Revision: ContentDigest([]byte("revision")), Run: "run-" + id, Commit: strings.Repeat("a", 40), Manifest: ContentDigest([]byte(id)), ArtifactID: "artifact-" + string(id), Attempt: 1, Phase: "PUBLISHED", Target: DeliveryTarget{Application: "app-" + id, Deployment: "dep-" + id, Component: "web", Generation: 2, Version: 7}}
		inputs = append(inputs, ReleaseInput{Pipeline: id, Run: m.Run})
		members = append(members, m)
	}
	step := func(user, action string, want error) {
		t.Helper()
		cmd := ReleaseCommand{Action: action, Expected: &f.Version}
		switch action {
		case "SAVE":
			cmd.Graph = &graph
		case "START":
			cmd.Inputs = inputs
		case "RELEASE":
			cmd.Digest = f.Digest
		case "APPROVE", "REJECT", "CANCEL":
			cmd.Digest, cmd.Reason = f.Digest, "reviewed"
		}
		next, err := f.Apply("tenant", devops.SubjectRef{ID: user, Kind: devops.SubjectUser}, cmd, now, members)
		if !errors.Is(err, want) {
			t.Fatalf("%s as %s: %v, want %v", action, user, err, want)
		}
		if err == nil {
			f = next
		}
	}
	step("editor", "SAVE", nil)
	members[0].SourceID = "tax"
	step("activator", "ACTIVATE", ErrInvalidFlow)
	members[0].SourceID = "freight"
	step("activator", "ACTIVATE", nil)
	step("editor", "DEACTIVATE", ErrFlowConflict)
	inputs[0].Run = "another"
	step("initiator", "START", ErrFlowConflict)
	inputs[0].Run = members[0].Run
	members[1].Attempt = 2
	step("initiator", "START", nil)
	if f.State != "BLOCKED" || f.Steps(f.State)[4].State != "BLOCKED" || f.Steps(f.State)[3].State != "SKIPPED" {
		t.Fatal("retried branch reached review")
	}
	step("reviewer", "APPROVE", ErrFlowConflict)
	step("initiator", "RESET", nil)
	members[1].Attempt = 1
	step("initiator", "START", nil)
	if f.State != "WAITING_APPROVAL" || f.Steps(f.State)[4].State != "SKIPPED" || f.Current(f.Expires, members) != "EXPIRED" {
		t.Fatal("review branch or timeout incorrect")
	}
	for _, id := range []string{"editor", "activator", "initiator"} {
		step(id, "APPROVE", ErrPublicationDenied)
	}
	step("reviewer", "REJECT", nil)
	step("initiator", "RELEASE", ErrFlowConflict)
	step("editor", "RESET", nil)
	step("initiator", "START", nil)
	oldDigest := f.Digest
	step("editor", "CANCEL", nil)
	step("editor", "RESET", nil)
	step("initiator", "START", nil)
	if f.Digest == oldDigest {
		t.Fatal("reused a cancelled approval")
	}
	step("reviewer", "APPROVE", nil)
	if !f.FrozenBatchMatches("tenant") || f.FrozenBatchMatches("foreign") {
		t.Fatal("approval does not bind tenant")
	}
	for _, mutate := range []func(*ReleaseFlow){
		func(g *ReleaseFlow) { g.StartedBy = "substitute" },
		func(g *ReleaseFlow) { g.ApprovedBy = g.Author },
		func(g *ReleaseFlow) { g.Expires = g.Expires.Add(time.Hour) },
		func(g *ReleaseFlow) { g.Version++ },
		func(g *ReleaseFlow) { g.Digest = ContentDigest([]byte("another")) },
	} {
		changed := f
		mutate(&changed)
		if _, err := changed.Apply("tenant", devops.SubjectRef{Kind: devops.SubjectUser, ID: "publisher"}, ReleaseCommand{Action: "RELEASE", Expected: &changed.Version, Digest: changed.Digest}, now, members); !errors.Is(err, ErrFlowConflict) {
			t.Fatal("changed frozen facts reached release", err)
		}
	}

	members[0].Target.Generation++
	step("initiator", "RELEASE", ErrFlowConflict)
	if f.Current(now, members) != "BLOCKED" {
		t.Fatal("replaced target did not invalidate approval")
	}
	members[0].Target.Generation--
	m := members[0]
	g := Enrollment{Destination: Destination{ProjectID: "shop", PipelineID: m.Pipeline, RevisionDigest: m.Revision}, Target: m.Target}
	d := Delivery{Candidate: Candidate{RunID: m.Run, Commit: m.Commit}, Artifact: &ArtifactVersion{ManifestDigest: m.Manifest}}
	d.Artifact.ID = "artifact-freight"
	h := Handoff{SourceGeneration: 2, Expected: 7}
	if f.AllowsDeployment(g, d, h, now) {
		t.Fatal("review alone deployed")
	}
	step("initiator", "RELEASE", nil)
	if !f.AllowsDeployment(g, d, h, now) || f.AllowsDeployment(g, d, h, f.Expires) {
		t.Fatal("approved deployment window not enforced")
	}
	h.Expected++
	if f.AllowsDeployment(g, d, h, now) {
		t.Fatal("unapproved hosting version")
	}
	d.Artifact.ManifestDigest = members[1].Manifest
	if f.AllowsDeployment(g, d, Handoff{}, now) {
		t.Fatal("substituted manifest")
	}
	members[0].Phase = "DEPLOYED"
	if f.Current(now, members) != "RELEASING" || f.Current(f.Expires, members) != "FAILED" {
		t.Fatal("partial release reported success or waited forever")
	}
	members[1].Phase = "DEPLOY_FAILED"
	if f.Current(now, members) != "FAILED" {
		t.Fatal("failed receipt ignored")
	}
	members[1].Phase = "DEPLOYED"
	if f.Current(now, members) != "SUCCEEDED" {
		t.Fatal("verified rollouts not complete")
	}
	step("initiator", "RESET", nil)
	step("activator", "DEACTIVATE", nil)
	if f.Controls("tax") {
		t.Fatal("deactivated editor still controls deployment")
	}
}
