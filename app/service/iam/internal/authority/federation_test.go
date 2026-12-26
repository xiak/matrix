package authority

import (
	"strings"
	"testing"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

func TestFederationReplacementRequiresExplicitConsent(t *testing.T) {
	for _, body := range []string{
		`{"requestId":"change","enabled":true,"bindings":[]}`,
		`{"requestId":"change","expectedVersion":0,"bindings":[]}`,
		`{"requestId":"change","expectedVersion":0,"enabled":null,"bindings":[]}`,
		`{"requestId":"change","expectedVersion":0,"enabled":false,"bindings":null}`,
		`{"requestId":"change","expectedVersion":0,"enabled":false,"bindings":[],"issuer":"https://untrusted"}`,
	} {
		var cmd iamv1.SetFederationRequest
		if iamv1.DecodeRequest(strings.NewReader(body), &cmd) == nil {
			t.Fatal("incomplete or untrusted intent accepted")
		}
	}
	var change iamv1.SetFederationRequest
	if iamv1.DecodeRequest(strings.NewReader(`{"requestId":"change","expectedVersion":0,"enabled":false,"bindings":[]}`), &change) != nil || !ValidFederationSettings(change) {
		t.Fatal("explicit disable denied")
	}
	change.Enabled = true
	if ValidFederationSettings(change) {
		t.Fatal("empty source enabled")
	}
	change.Bindings = []iamv1.FederationBinding{{UserID: "a", Subject: "Abc"}, {UserID: "b", Subject: "abc"}}
	if !ValidFederationSettings(change) {
		t.Fatal("case-sensitive subjects collapsed")
	}
	for _, binding := range []iamv1.FederationBinding{
		{UserID: "c", Subject: "Abc"}, {UserID: "a", Subject: "opaque"}, {UserID: "c", Subject: "two names"},
		{UserID: "c", Subject: "\u200b"}, {UserID: "c", Subject: strings.Repeat("x", 256)},
	} {
		cmd := change
		cmd.Bindings = append(cmd.Bindings, binding)
		if ValidFederationSettings(cmd) {
			t.Fatal("ambiguous binding accepted")
		}
	}
}
