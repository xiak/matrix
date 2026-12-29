package devopssourcev1

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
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
	allowed["example-v1"] = webhookProtocol{required: []string{"X-Callback-Id", "X-Callback-Proof"}}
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
