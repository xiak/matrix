package devopssourcev1

import (
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

func TestGatewayForwardsOnlyReviewedFieldsAndPreservesAmbiguity(t *testing.T) {
	raw := http.Header{}
	raw.Set("x-gitea-event", "pull_request")
	raw.Set(GiteaDelivery, "id")
	raw.Add(GiteaSignature, "first")
	raw.Add("x-gitea-signature", "second")
	raw.Set("Authorization", "user")
	raw.Set("X-Gitea-Token", "unrelated")
	raw.Set("X-Hub-Signature-256", "compat")
	other := http.Header{}
	ForwardWebhookHeaders(other, raw)
	if len(other) != 3 || other.Get(GiteaEvent) != "pull_request" || other.Get(GiteaDelivery) != "id" ||
		!slices.Equal(other.Values(GiteaSignature), []string{"first", "second"}) || len(ReadWebhookHeaders(other)) != 0 {
		t.Fatal("forwarder added authority, changed metadata or collapsed ambiguous signature")
	}
	raw.Set(GiteaSignature, "signature")
	if len(ReadWebhookHeaders(raw)[GiteaAdapterID]) != 3 {
		t.Fatal("lost complete envelope")
	}
	for _, name := range []string{GiteaEvent, GiteaDelivery, GiteaSignature} {
		for _, values := range [][]string{nil, {""}, {"a", "b"}, {strings.Repeat("x", 257)}, {"a\tb"}, {"\xff"}} {
			headers := raw.Clone()
			headers[name] = values
			if len(ReadWebhookHeaders(headers)) != 0 {
				t.Errorf("accepted malformed field %s", name)
			}
		}
	}
}

func TestWebhookProtocolsDoNotCombinePartialOrCompatibilityHeaders(t *testing.T) {
	allowed := maps.Clone(protocols)
	allowed["example-v1"] = protocol{required: []string{"X-Callback-Id", "X-Callback-Proof"}}
	raw := http.Header{GiteaEvent: {"pull_request"}, GiteaDelivery: {"g-id"}, "X-Callback-Proof": {"other-proof"}}
	if len(collect(raw, allowed)) != 0 {
		t.Fatal("assembled mixed metadata")
	}
	raw.Set("X-Callback-Id", "other-id")
	if got := collect(raw, allowed); len(got) != 1 || got["example-v1"]["X-Callback-Id"] != "other-id" {
		t.Fatal("missing second envelope")
	}
	raw.Set(GiteaSignature, "g-proof")
	both := collect(raw, allowed)
	if len(both) != 2 || len(both[GiteaAdapterID]) != 3 || both[GiteaAdapterID][GiteaSignature] != "g-proof" ||
		len(both["example-v1"]) != 2 || both["example-v1"]["X-Callback-Proof"] != "other-proof" {
		t.Fatal("overlapping protocol metadata was mixed or dropped")
	}
}

func TestSourcePurposesAreIndependent(t *testing.T) {
	allowed := sourceProtocols{GiteaAdapterID: protocols[GiteaAdapterID]}
	allowed["read-only"] = protocol{}
	allowed["events"] = protocol{required: []string{"X-Callback-Id"}}
	allowed["executor"] = protocol{managedRepository: regexp.MustCompile(`^project-[a-z]+$`)}
	allowed["report"] = protocol{numericCheckStatus: true}
	if got := collect(http.Header{"X-Callback-Id": {"one"}}, allowed); len(got) != 1 || got["events"]["X-Callback-Id"] != "one" {
		t.Fatalf("only the registered webhook may recognize an event: %v", got)
	}
	for _, id := range []devopsv1.ResourceID{"read-only", "events", "report", "missing"} {
		if allowed.managed(id, "42") || allowed.managed(id, "project-pay") {
			t.Fatal("unapproved managed source", id)
		}
	}
	if !allowed.managed("executor", "project-pay") || allowed.managed("executor", "42") ||
		!allowed.managed(GiteaAdapterID, "42") || allowed.managed(GiteaAdapterID, "project-pay") {
		t.Fatal("providers must use their own repository rules")
	}
	reporters := allowed.checkReporters()
	if !slices.Equal(reporters, []devopsv1.ResourceID{"report", GiteaAdapterID}) {
		t.Fatal(reporters)
	}
	reporters[0] = "unknown"
	if allowed.checkReporters()[0] != "report" || ManagedRepository("executor", "project-pay") || slices.Contains(CheckReporterIDs(), devopsv1.ResourceID("report")) {
		t.Fatal("test registration or caller mutation changed the shipped protocols")
	}
}

func TestGitLabStatusDoesNotGrantIngressOrExecutorAccess(t *testing.T) {
	id := devopsv1.GitLabAdapterID
	if !slices.Contains(CheckReporterIDs(), id) || RelayPath(id) != "" || ManagedRepository(id, "151") {
		t.Fatal("unexpected GitLab capabilities")
	}
	if got := ReadWebhookHeaders(http.Header{"X-Gitlab-Event": {"Merge Request Hook"}, "X-Gitlab-Token": {"test"}}); len(got) != 0 {
		t.Fatal("GitLab headers were admitted")
	}
}
