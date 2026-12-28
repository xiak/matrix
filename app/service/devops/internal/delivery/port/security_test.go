package port

import (
	"strings"
	"testing"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

// IAM publishes a new immutable consent template for every DevOps profile
// that carries the delegated action. A stale head makes even UNBOUND
// discovery unavailable and can hide an existing grant during an upgrade.
func TestWorkloadRolesFollowDevOpsProfileHistory(t *testing.T) {
	current, ok := iamv1.LookupAuthorizationProfile(iamv1.ProductDevOps)
	if !ok {
		t.Fatal("DevOps profile missing")
	}
	history := iamv1.HistoricalAuthorizationProfiles()
	checked := 0
	for _, action := range current.Actions {
		role, known := WorkloadRole(action.Action)
		if !known {
			continue
		}
		checked++
		want := uint64(1)
		for _, profile := range history {
			if profile.Product != current.Product {
				continue
			}
			for _, previous := range profile.Actions {
				if previous.Action == action.Action {
					want++
					break
				}
			}
		}
		if role.CurrentVersion() != want {
			t.Errorf("%s requires template version %d at profile %d, got %d", action.Action, want, current.Revision, role.CurrentVersion())
			continue
		}
		for version := want; version > 1; version-- {
			ref, found := role.Previous(version)
			if !found || ref.Version != version-1 || ref.ID != role.Template ||
				devopsv1.ValidateDigest("template", ref.ContentDigest) != nil || !role.Recognizes(ref) {
				t.Fatalf("missing previous consent for %s at version %d", role.Template, version)
			}
			ref.ContentDigest = "sha256:" + strings.Repeat("0", 64)
			if role.Recognizes(ref) {
				t.Fatalf("accepted a different historical digest for %s", role.Template)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no delegated actions checked")
	}
}

func TestAuthorizationIsBoundToExactRequest(t *testing.T) {
	value := Authorization{
		TenantID:   "tenant-one",
		Subject:    devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-one"},
		DecisionID: "decision-one",
		Action:     iamv1.ActionDevOpsPipelineActivate,
		Resource:   iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: "pipeline-one"},
		RequestID:  "request-one", CorrelationID: "correlation-one",
		TraceParent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
	}
	if err := ValidateAuthorizationForRequest(
		value, iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, "pipeline-one",
	); err != nil {
		t.Fatalf("validate matching authorization: %v", err)
	}
	for name, mutate := range map[string]func(*Authorization){
		"action":   func(value *Authorization) { value.Action = iamv1.ActionDevOpsPipelineUpdate },
		"kind":     func(value *Authorization) { value.Resource.Kind = iamv1.ResourcePipelineRun },
		"resource": func(value *Authorization) { value.Resource.ID = "pipeline-other" },
		"tenant":   func(value *Authorization) { value.TenantID = "invalid tenant" },
		"trace":    func(value *Authorization) { value.TraceParent = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := value
			mutate(&changed)
			if ValidateAuthorizationForRequest(
				changed, iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, "pipeline-one",
			) == nil {
				t.Fatal("mismatched authorization was accepted")
			}
		})
	}
}

func TestAuthorizationRequestRejectsUnsafeCredentialWithoutEchoingIt(t *testing.T) {
	secret := " bearer-secret\n"
	err := ValidateAuthorizationRequest(AuthorizationRequest{
		Credential: secret, Action: iamv1.ActionDevOpsProjectCreate,
		Resource:  iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsProject, ID: "project-one"},
		RequestID: "request-one", CorrelationID: "correlation-one",
	})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe credential error=%v", err)
	}
}

func TestAuthorizationRequestRejectsInvalidTraceParent(t *testing.T) {
	err := ValidateAuthorizationRequest(AuthorizationRequest{
		Credential: "bearer-secret", Action: iamv1.ActionDevOpsProjectRead,
		Resource:  iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsProject, ID: "project-one"},
		RequestID: "request-one", CorrelationID: "correlation-one", TraceParent: "forged",
	})
	if err == nil {
		t.Fatal("invalid traceparent was accepted")
	}
}
