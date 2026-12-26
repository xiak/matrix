package auditv1

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/api/contractjson"
)

func TestCanonicalEventPreservesTenantBytesAndDigest(t *testing.T) {
	event := Event{
		APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-example",
		TenantID: "organization-example", Actor: ActorReference{Type: ActorUser, ID: "principal-example"},
		IAMDecisionID: "decision-example", Action: ActionPaaSDeploymentCreated,
		Target: TargetReference{Kind: TargetDeployment, ID: "deployment-example"}, Result: ResultAccepted,
		RequestDigest: "sha256:" + strings.Repeat("1", 64), RequestID: "request-example",
		CorrelationID: "correlation-example", OperationID: "operation-example",
		OccurredAt: time.Date(2026, 8, 25, 3, 4, 5, 0, time.UTC),
	}
	// This is the accepted tenant canonical wire format, not an implementation snapshot.
	const expected = `{"canonicalVersion":"matrix.audit.canonical-event.v1","source":"PAAS","event":{"apiVersion":"audit.matrix.xiak.com/v1","kind":"AuditEvent","eventId":"event-example","tenantId":"organization-example","actor":{"type":"USER","id":"principal-example"},"iamDecisionId":"decision-example","action":"paas.deployment.created","target":{"kind":"DEPLOYMENT","id":"deployment-example"},"result":"ACCEPTED","requestDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","requestId":"request-example","correlationId":"correlation-example","operationId":"operation-example","occurredAt":"2026-08-25T03:04:05.000000Z"}}`
	document, digest, err := CanonicalizeEvent(SourcePaaS, event)
	expectedDigest := sha256.Sum256([]byte(expected))
	if err != nil || document != expected || digest != "sha256:"+hex.EncodeToString(expectedDigest[:]) {
		t.Fatalf("historical tenant canonical bytes/digest changed: %v", err)
	}
	if _, _, err := CanonicalizeEvent(SourceIAM, event); err == nil {
		t.Fatal("canonical encoder accepted another producer source")
	}
}

func TestCanonicalAuthorityEvidenceIsActionBound(t *testing.T) {
	event := Event{
		APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-attachment",
		TenantID: "account-example", Actor: ActorReference{Type: ActorUser, ID: "user-example"},
		IAMDecisionID: "decision-example", Action: ActionIAMPolicyAttachmentCreated,
		Target: TargetReference{Kind: TargetPolicyAttachment, ID: "attachment-example"}, Result: ResultSucceeded,
		RequestDigest: "sha256:" + strings.Repeat("1", 64), AuthorityEvidenceDigest: "sha256:" + strings.Repeat("2", 64),
		RequestID: "request-example", CorrelationID: "request-example",
		OccurredAt: time.Date(2026, 10, 9, 1, 2, 3, 0, time.UTC),
	}
	const expected = `{"canonicalVersion":"matrix.audit.canonical-event.v1","source":"IAM","event":{"apiVersion":"audit.matrix.xiak.com/v1","kind":"AuditEvent","eventId":"event-attachment","tenantId":"account-example","actor":{"type":"USER","id":"user-example"},"iamDecisionId":"decision-example","action":"iam.policy-attachment.created","target":{"kind":"POLICY_ATTACHMENT","id":"attachment-example"},"result":"SUCCEEDED","requestDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","authorityEvidenceDigest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","requestId":"request-example","correlationId":"request-example","occurredAt":"2026-10-09T01:02:03.000000Z"}}`
	document, digest, err := CanonicalizeEvent(SourceIAM, event)
	expectedDigest := sha256.Sum256([]byte(expected))
	if err != nil || document != expected || digest != "sha256:"+hex.EncodeToString(expectedDigest[:]) {
		t.Fatalf("attachment authority evidence is not canonical: %v", err)
	}
	for name, mutate := range map[string]func(*Event){
		"invalid digest":   func(value *Event) { value.AuthorityEvidenceDigest = "sha256:short" },
		"unrelated action": func(value *Event) { value.Action = ActionIAMPolicyCreated; value.Target.Kind = TargetPolicy },
	} {
		t.Run(name, func(t *testing.T) {
			changed := event
			mutate(&changed)
			if ValidateEventForSource(SourceIAM, changed) == nil {
				t.Fatal("authority evidence escaped its closed IAM action")
			}
		})
	}
	event.AuthorityEvidenceDigest = ""
	if _, _, err := CanonicalizeEvent(SourceIAM, event); err != nil {
		t.Fatal("historical attachment event without new evidence no longer decodes", err)
	}
	roleTrust := event
	roleTrust.EventID = "event-role-trust"
	roleTrust.Action = ActionIAMRoleTrustSet
	roleTrust.Target = TargetReference{Kind: TargetRole, ID: "role-example"}
	roleTrust.AuthorityEvidenceDigest = "sha256:" + strings.Repeat("3", 64)
	if _, _, err := CanonicalizeEvent(SourceIAM, roleTrust); err != nil {
		t.Fatal("current Role Trust authority evidence was rejected", err)
	}
	// Retained predecessor facts have no authority-evidence field. Keeping
	// their exact bytes readable does not authorize a current IAM mutation.
	roleTrust.AuthorityEvidenceDigest = ""
	if _, _, err := CanonicalizeEvent(SourceIAM, roleTrust); err != nil {
		t.Fatal("historical Role Trust event without evidence no longer decodes", err)
	}
	for _, action := range []Action{ActionIAMRoleUpdated, ActionIAMRoleDisabled, ActionIAMRoleEnabled, ActionIAMRoleDeleted} {
		lifecycle := event
		lifecycle.EventID = EventID("event-" + string(action))
		lifecycle.Action = action
		lifecycle.Target = TargetReference{Kind: TargetRole, ID: "role-lifecycle"}
		lifecycle.AuthorityEvidenceDigest = "sha256:" + strings.Repeat("4", 64)
		if _, _, err := CanonicalizeEvent(SourceIAM, lifecycle); err != nil {
			t.Fatalf("current %s authority evidence was rejected: %v", action, err)
		}
		lifecycle.AuthorityEvidenceDigest = ""
		if _, _, err := CanonicalizeEvent(SourceIAM, lifecycle); err != nil {
			t.Fatalf("historical %s event without evidence no longer decodes: %v", action, err)
		}
	}
}

func TestSelfServiceFactsRequireTheActualTenantUser(t *testing.T) {
	for _, contract := range []struct {
		action Action
		target TargetKind
	}{{ActionIAMOtherSessionsRevoked, TargetPrincipal}, {ActionIAMNotificationContactVerificationStarted, TargetUser}, {ActionIAMNotificationContactVerified, TargetUser}, {ActionIAMNotificationContactReplaced, TargetUser}, {ActionIAMAuthenticatorBound, TargetPrincipal},
		{ActionIAMAuthenticatorReplaced, TargetPrincipal}, {ActionIAMAuthenticatorRemoved, TargetPrincipal}, {ActionIAMAuthenticatorRecoveryStarted, TargetPrincipal}, {ActionIAMAuthenticatorRecovered, TargetPrincipal}, {ActionIAMRecoveryCodesRegenerated, TargetPrincipal}} {
		t.Run(string(contract.action), func(t *testing.T) {
			valid := Event{APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-others", TenantID: "account-one",
				Actor: ActorReference{Type: ActorUser, ID: "user-one"}, Action: contract.action,
				Target: TargetReference{Kind: contract.target, ID: "user-one"}, Result: ResultSucceeded,
				RequestDigest: "sha256:" + strings.Repeat("a", 64), RequestID: "request-one", CorrelationID: "request-one",
				OccurredAt: time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)}
			if _, _, err := CanonicalizeEvent(SourceIAM, valid); err != nil {
				t.Fatal(err)
			}
			for _, mutate := range []func(*Event){
				func(v *Event) { v.Actor.Type = ActorSystem },
				func(v *Event) { v.Actor.Type = ActorServiceAccount },
				func(v *Event) { v.Actor.AccessKeyID = "key-one" },
				func(v *Event) { v.Target.ID = "another-user" },
				func(v *Event) { v.Target.Kind = TargetSession },
				func(v *Event) { v.Target.TenantID = v.TenantID },
				func(v *Event) { v.TenantID, v.InstallationID = "", "installation-one" },
				func(v *Event) { v.IAMDecisionID = "invented-permit" },
				func(v *Event) { v.OperationID = "invented-operation" },
				func(v *Event) { v.Result = ResultDenied },
			} {
				value := valid
				mutate(&value)
				if ValidateEventForSource(SourceIAM, value) == nil {
					t.Fatal("unrelated authority accepted as tenant self-service")
				}
			}
			if ValidateEventForSource(SourcePaaS, valid) == nil {
				t.Fatal("another producer accepted")
			}
		})
	}
}

func TestPasswordResetRequiredIsOnlyAnAuthenticatedTenantDenial(t *testing.T) {
	valid := Event{APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-reset-required", TenantID: "account-one",
		Actor: ActorReference{Type: ActorUser, ID: "user-one"}, Action: Action("iam.user.password-reset-required"),
		Target: TargetReference{Kind: TargetUser, ID: "user-one"}, Result: ResultDenied,
		RequestDigest: "sha256:" + strings.Repeat("a", 64), RequestID: "request-one", CorrelationID: "request-one",
		OccurredAt: time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)}
	if _, _, err := CanonicalizeEvent(SourceIAM, valid); err != nil {
		t.Fatal("authenticated terminal denial rejected", err)
	}
	for name, mutate := range map[string]func(*Event){
		"success":      func(v *Event) { v.Result = ResultSucceeded },
		"accepted":     func(v *Event) { v.Result = ResultAccepted },
		"other user":   func(v *Event) { v.Target.ID = "other-user" },
		"system":       func(v *Event) { v.Actor.Type = ActorSystem },
		"service":      func(v *Event) { v.Actor.Type = ActorServiceAccount },
		"key":          func(v *Event) { v.Actor.AccessKeyID = "key-one" },
		"decision":     func(v *Event) { v.IAMDecisionID = "not-a-permit" },
		"operation":    func(v *Event) { v.OperationID = "not-an-operation" },
		"installation": func(v *Event) { v.TenantID, v.InstallationID = "", "installation-one" },
		"target scope": func(v *Event) { v.Target.TenantID = v.TenantID },
		"session":      func(v *Event) { v.Target.Kind = TargetSession },
	} {
		t.Run(name, func(t *testing.T) {
			value := valid
			mutate(&value)
			if ValidateEventForSource(SourceIAM, value) == nil {
				t.Fatal("reset instruction became another authority or success fact")
			}
		})
	}
	if ValidateEventForSource(SourcePaaS, valid) == nil || ValidateEventForSource(SourceAudit, valid) == nil {
		t.Fatal("another producer admitted a password authentication fact")
	}
}

func TestAccessKeyFactsRequireRealTenantUserDecisions(t *testing.T) {
	event := Event{APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-key", TenantID: "account-a",
		Actor: ActorReference{Type: ActorUser, ID: "manager-a"}, IAMDecisionID: "decision-key", Target: TargetReference{Kind: TargetAccessKey, ID: "key-a"},
		Result: ResultSucceeded, RequestID: "request-key", CorrelationID: "request-key", RequestDigest: "sha256:" + strings.Repeat("1", 64),
		OccurredAt: time.Date(2026, 9, 17, 0, 0, 0, 0, time.UTC)}
	for _, action := range []Action{ActionIAMAccessKeyCreated, ActionIAMAccessKeyEnabled, ActionIAMAccessKeyDisabled, ActionIAMAccessKeyNetworkRestrictionsUpdated, ActionIAMAccessKeyDeleted} {
		event.Action = action
		if _, _, err := CanonicalizeEvent(SourceIAM, event); err != nil {
			t.Fatal("valid AccessKey fact rejected", err)
		}
		for name, change := range map[string]func(*Event){
			"no decision":      func(e *Event) { e.IAMDecisionID = "" },
			"no tenant":        func(e *Event) { e.TenantID = "" },
			"platform":         func(e *Event) { e.TenantID = ""; e.InstallationID = "installation-a" },
			"target namespace": func(e *Event) { e.Target.TenantID = e.TenantID },
			"user target":      func(e *Event) { e.Target.Kind = TargetUser },
			"failure":          func(e *Event) { e.Result = ResultDenied },
			"system":           func(e *Event) { e.Actor = ActorReference{Type: ActorSystem, ID: "iam"} },
			"service":          func(e *Event) { e.Actor = ActorReference{Type: ActorServiceAccount, ID: "service-a"} },
			"role": func(e *Event) {
				e.Actor = ActorReference{Type: ActorRole, ID: "role-a", RoleSession: &RoleSessionReference{SessionID: "session-a", SourceUserID: "user-a"}}
			},
		} {
			t.Run(string(action)+"/"+name, func(t *testing.T) {
				changed := event
				change(&changed)
				if _, _, err := CanonicalizeEvent(SourceIAM, changed); err == nil {
					t.Fatal("AccessKey fact widened the closed source/actor/target contract")
				}
			})
		}
		if _, _, err := CanonicalizeEvent(SourcePaaS, event); err == nil {
			t.Fatal("another producer asserted IAM credential lifecycle")
		}
	}
}

func TestAdministratorRoleSessionRevocationRequiresItsOwnDecision(t *testing.T) {
	event := Event{APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-admin-revoke", TenantID: "account-a",
		Actor: ActorReference{Type: ActorUser, ID: "admin-a"}, IAMDecisionID: "decision-a", Action: ActionIAMRoleSessionAdminRevoked,
		Target: TargetReference{Kind: TargetRoleSession, ID: "session-a"}, Result: ResultSucceeded,
		RequestID: "request-a", CorrelationID: "request-a", RequestDigest: "sha256:" + strings.Repeat("1", 64),
		OccurredAt: time.Date(2026, 9, 17, 0, 0, 0, 0, time.UTC)}
	if _, _, err := CanonicalizeEvent(SourceIAM, event); err != nil {
		t.Fatal("valid administrator fact rejected", err)
	}
	for name, change := range map[string]func(*Event){
		"no decision": func(e *Event) { e.IAMDecisionID = "" },
		"system":      func(e *Event) { e.Actor = ActorReference{Type: ActorSystem, ID: "iam"} },
		"service":     func(e *Event) { e.Actor = ActorReference{Type: ActorServiceAccount, ID: "service-a"} },
		"role": func(e *Event) {
			e.Actor = ActorReference{Type: ActorRole, ID: "role-a", RoleSession: &RoleSessionReference{SessionID: "session-a", SourceUserID: "user-a"}}
		},
		"wrong target":  func(e *Event) { e.Target.Kind = TargetRole },
		"target tenant": func(e *Event) { e.Target.TenantID = "account-a" },
		"installation":  func(e *Event) { e.TenantID = ""; e.InstallationID = "installation-a" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := event
			change(&copy)
			if _, _, err := CanonicalizeEvent(SourceIAM, copy); err == nil {
				t.Fatal("administrator fact widened authority")
			}
		})
	}
	event.Action, event.IAMDecisionID = ActionIAMRoleSessionRevoked, ""
	if _, _, err := CanonicalizeEvent(SourceIAM, event); err != nil {
		t.Fatal("source self-revocation gained a decision requirement", err)
	}
}

func TestLegacyOrganizationCreationRetainsItsTenantCanonicalContract(t *testing.T) {
	event := Event{
		APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-legacy-organization",
		TenantID: "organization-original", Actor: ActorReference{Type: ActorUser, ID: "principal-original"},
		IAMDecisionID: "decision-original", Action: ActionIAMOrganizationCreated,
		Target: TargetReference{Kind: TargetOrganization, ID: "organization-created"}, Result: ResultSucceeded,
		RequestDigest: "sha256:" + strings.Repeat("1", 64), RequestID: "request-original",
		CorrelationID: "request-original", OccurredAt: time.Date(2026, 8, 25, 3, 4, 5, 0, time.UTC),
	}
	const expected = `{"canonicalVersion":"matrix.audit.canonical-event.v1","source":"IAM","event":{"apiVersion":"audit.matrix.xiak.com/v1","kind":"AuditEvent","eventId":"event-legacy-organization","tenantId":"organization-original","actor":{"type":"USER","id":"principal-original"},"iamDecisionId":"decision-original","action":"iam.organization.created","target":{"kind":"ORGANIZATION","id":"organization-created"},"result":"SUCCEEDED","requestDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","requestId":"request-original","correlationId":"request-original","occurredAt":"2026-08-25T03:04:05.000000Z"}}`
	document, digest, err := CanonicalizeEvent(SourceIAM, event)
	expectedDigest := sha256.Sum256([]byte(expected))
	if err != nil || document != expected || digest != "sha256:"+hex.EncodeToString(expectedDigest[:]) {
		t.Fatal("legacy organization fact changed its canonical contract")
	}
	event.TenantID, event.InstallationID = "", "installation-original"
	if _, _, err := CanonicalizeEvent(SourceIAM, event); err == nil {
		t.Fatal("legacy organization action was reclassified as a platform lifecycle fact")
	}
}

func TestUserRoleLineageRetainsItsCanonicalContract(t *testing.T) {
	event := Event{
		APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-role-exit", TenantID: "account-original",
		Actor: ActorReference{Type: ActorRole, ID: "role-original", RoleSession: &RoleSessionReference{
			SessionID: "role-session-original", SourceUserID: "user-original",
		}},
		Action: ActionIAMRoleSessionExited, Target: TargetReference{Kind: TargetRoleSession, ID: "role-session-original"},
		Result: ResultSucceeded, RequestDigest: "sha256:" + strings.Repeat("2", 64), RequestID: "request-role-exit",
		CorrelationID: "request-role-exit", OccurredAt: time.Date(2026, 9, 30, 8, 0, 0, 0, time.UTC),
	}
	const expected = `{"canonicalVersion":"matrix.audit.canonical-event.v1","source":"IAM","event":{"apiVersion":"audit.matrix.xiak.com/v1","kind":"AuditEvent","eventId":"event-role-exit","tenantId":"account-original","actor":{"type":"ROLE","id":"role-original","roleSession":{"sessionId":"role-session-original","sourceUserId":"user-original"}},"action":"iam.role-session.exited","target":{"kind":"ROLE_SESSION","id":"role-session-original"},"result":"SUCCEEDED","requestDigest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","requestId":"request-role-exit","correlationId":"request-role-exit","occurredAt":"2026-09-30T08:00:00.000000Z"}}`
	document, digest, err := CanonicalizeEvent(SourceIAM, event)
	expectedDigest := sha256.Sum256([]byte(expected))
	if err != nil || document != expected || digest != "sha256:"+hex.EncodeToString(expectedDigest[:]) {
		t.Fatal("existing USER RoleSession fact changed its canonical contract")
	}
}

func TestAuditExamplesPassDomainValidation(t *testing.T) {
	tests := []struct {
		name string
		run  func(*testing.T)
	}{
		{"PaaS event", validAuditEvent("examples/event-paas.json", SourcePaaS)},
		{"DevOps event", validAuditEvent("examples/event-devops.json", SourceDevOps)},
		{"denied IAM event", validAuditEvent("examples/event-iam-denied.json", SourceIAM)},
		{"ingestion result", validAuditExample[IngestionResult]("examples/ingestion-result.json", ValidateIngestionResult)},
		{"query request", validAuditExample[QueryRecordsRequest]("examples/query-records-request.json", ValidateQueryRecordsRequest)},
		{"record page", validAuditExample[RecordPage]("examples/record-page.json", ValidateRecordPage)},
		{"verify request", validAuditExample[VerifyChainRequest]("examples/verify-chain-request.json", ValidateVerifyChainRequest)},
		{"chain verification", validAuditExample[ChainVerification]("examples/chain-verification.json", ValidateChainVerification)},
		{"readiness", validAuditExample[Readiness]("examples/readiness.json", ValidateReadiness)},
		{"problem", validAuditExample[Problem]("examples/problem.json", ValidateProblem)},
	}
	for _, test := range tests {
		t.Run(test.name, test.run)
	}
}

func TestAuditInputCannotForgeSourceOrQueryTenant(t *testing.T) {
	event := `{"apiVersion":"audit.matrix.xiak.com/v1","kind":"AuditEvent","source":"IAM","eventId":"event-example","tenantId":"organization-example","actor":{"type":"SYSTEM","id":"paas"},"iamDecisionId":"decision-example","action":"paas.deployment.created","target":{"kind":"DEPLOYMENT","id":"deployment-example"},"result":"ACCEPTED","requestDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","requestId":"request-example","correlationId":"correlation-example","operationId":"operation-example","occurredAt":"2026-08-25T03:04:05.000000Z"}`
	var decodedEvent Event
	if err := DecodeRequest(strings.NewReader(event), &decodedEvent); !errors.Is(err, contractjson.ErrUnknownField) {
		t.Fatalf("forged event source error = %v, want unknown field", err)
	}

	for name, query := range map[string]string{
		"tenant":  `{"pageSize":10,"tenantId":"organization-forged"}`,
		"subject": `{"pageSize":10,"subject":{"type":"USER","id":"principal-forged"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var request QueryRecordsRequest
			if err := DecodeRequest(strings.NewReader(query), &request); !errors.Is(err, contractjson.ErrUnknownField) {
				t.Fatalf("forged query %s error = %v, want unknown field", name, err)
			}
		})
	}

	var request QueryRecordsRequest
	if err := DecodeRequest(strings.NewReader(`{"pageSize":10,"pageSize":20}`), &request); !errors.Is(err, contractjson.ErrDuplicateField) {
		t.Fatalf("duplicate query field error = %v, want duplicate field", err)
	}
	if err := DecodeRequest(strings.NewReader(`{"pageSize":10} {}`), &request); !errors.Is(err, contractjson.ErrTrailingData) {
		t.Fatalf("trailing query document error = %v, want trailing data", err)
	}
	oversized := `{"pageSize":10,"cursor":"` + strings.Repeat("A", int(MaxRequestBytes)) + `"}`
	if err := DecodeRequest(strings.NewReader(oversized), &request); !errors.Is(err, contractjson.ErrDocumentTooLarge) {
		t.Fatalf("oversized query error = %v, want document too large", err)
	}
}

func TestAuditActionCatalogIsClosedAndSourceBound(t *testing.T) {
	for _, action := range AllActions() {
		contract, known := ContractForAction(action)
		if !known || contract.Source == "" || contract.Target == "" || len(contract.Results) == 0 {
			t.Fatalf("action %q has an incomplete contract: %#v", action, contract)
		}
		event := Event{
			APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-example",
			TenantID: "organization-example", Actor: ActorReference{Type: ActorSystem, ID: "system-example"},
			Action: action, Target: TargetReference{Kind: contract.Target, ID: "target-example"},
			Result:        contract.Results[0],
			RequestDigest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
			RequestID:     "request-example", CorrelationID: "correlation-example",
			OccurredAt: time.Date(2026, 8, 25, 3, 4, 5, 0, time.UTC),
		}
		if contract.IAMDecisionRequired {
			event.IAMDecisionID = "decision-example"
		}
		if action == ActionIAMAuthorizationDecided {
			event.Target.ID = string(event.IAMDecisionID)
		}
		if contract.OperationRequired {
			event.OperationID = "operation-example"
		}
		if contract.OutcomeRequired {
			event.Outcome, event.Reason = OutcomeSucceeded, ReasonCompleted
		}
		if contract.PlatformOnly {
			event.TenantID, event.InstallationID = "", "installation-example"
			if len(contract.SystemActorIDs) == 0 {
				event.Actor.Type = ActorUser
			}
			if contract.TargetMatchesInstallation {
				event.Target.ID = event.InstallationID
			}
		}
		if len(contract.SystemActorIDs) > 0 {
			event.Actor = ActorReference{Type: ActorSystem, ID: contract.SystemActorIDs[0]}
		}
		if contract.UserActorRequired {
			event.Actor.Type = ActorUser
		}
		if action == ActionIAMUserPasswordResetRequired || action == ActionIAMOtherSessionsRevoked || action == ActionIAMNotificationContactVerificationStarted || action == ActionIAMNotificationContactVerified || action == ActionIAMNotificationContactReplaced || action == ActionIAMAuthenticatorBound || action == ActionIAMAuthenticatorReplaced || action == ActionIAMAuthenticatorRemoved || action == ActionIAMAuthenticatorRecoveryStarted || action == ActionIAMAuthenticatorRecovered || action == ActionIAMRecoveryCodesRegenerated {
			event.Target.ID = string(event.Actor.ID)
		}
		if contract.RoleActorRequired {
			event.Actor = ActorReference{Type: ActorRole, ID: "role-example",
				RoleSession: &RoleSessionReference{SessionID: event.Target.ID, SourceUserID: "source-example"}}
		}
		if contract.ServiceActorRequired {
			event.Actor = ActorReference{Type: ActorServiceAccount, ID: "service-example"}
		}
		if action == ActionIAMAccountRootCredentialsRecovered || action == ActionIAMTenantAdministratorRecovered || action == ActionIAMInstallationPrimaryCredentialsRecovered {
			event.Target.TenantID = "organization-recovered"
		}
		if err := ValidateEventForSource(contract.Source, event); err != nil {
			t.Fatalf("valid action contract %q rejected: %v", action, err)
		}
		if len(contract.SystemActorIDs) > 0 {
			for _, mutation := range []func(*Event){
				func(candidate *Event) { candidate.Actor.Type = ActorUser },
				func(candidate *Event) { candidate.Actor.ID = "another-system" },
			} {
				forged := event
				mutation(&forged)
				if ValidateEvent(forged) == nil {
					t.Fatalf("action %q accepted a forged platform system actor", action)
				}
			}
		}
		if contract.TargetMatchesInstallation {
			forged := event
			forged.Target.ID = "another-installation"
			if ValidateEvent(forged) == nil {
				t.Fatalf("action %q accepted another installation target", action)
			}
		}
		if contract.RoleActorRequired {
			for _, actorType := range []ActorType{ActorUser, ActorSystem, ActorServiceAccount} {
				forged := event
				forged.Actor = ActorReference{Type: actorType, ID: event.Actor.ID}
				if ValidateEvent(forged) == nil {
					t.Fatal("role exit accepted another actor type")
				}
			}
		}
		if contract.UserActorRequired {
			for _, actorType := range []ActorType{ActorSystem, ActorServiceAccount} {
				forged := event
				forged.Actor.Type = actorType
				if ValidateEvent(forged) == nil {
					t.Fatal("attachment fact accepted a non-USER actor")
				}
			}
		}
		if contract.ServiceActorRequired {
			for _, actorType := range []ActorType{ActorUser, ActorSystem, ActorRole} {
				forged := event
				forged.Actor = ActorReference{Type: actorType, ID: event.Actor.ID}
				if actorType == ActorRole {
					forged.Actor.RoleSession = &RoleSessionReference{SessionID: event.Target.ID, SourceServicePrincipalID: event.Actor.ID}
				}
				if ValidateEvent(forged) == nil {
					t.Fatal("service role issuance accepted another actor type")
				}
			}
		}
		if err := ValidateEventForSource(otherAuditSource(contract.Source), event); err == nil {
			t.Fatalf("action %q accepted a forged source", action)
		}
		wrongNamespace := event
		if action == ActionIAMAccountRootCredentialsRecovered || action == ActionIAMTenantAdministratorRecovered || action == ActionIAMInstallationPrimaryCredentialsRecovered {
			wrongNamespace.Target.TenantID = ""
		} else {
			wrongNamespace.Target.TenantID = "organization-forged"
		}
		if ValidateEvent(wrongNamespace) == nil {
			t.Fatalf("action %q accepted an invalid target tenant namespace", action)
		}
		wrongAuthority := event
		if contract.PlatformOnly {
			wrongAuthority.TenantID, wrongAuthority.InstallationID = TenantID(event.InstallationID), ""
		} else {
			wrongAuthority.TenantID, wrongAuthority.InstallationID = "", string(event.TenantID)
		}
		if ValidateEvent(wrongAuthority) == nil {
			t.Fatalf("action %q accepted another authority namespace", action)
		}
	}
	if _, known := ContractForAction(Action("audit.unregistered")); known {
		t.Fatal("unregistered Audit action has a contract")
	}
}

func TestServiceRoleConsentFactsRequireTenantUserDecisions(t *testing.T) {
	for action, target := range map[Action]TargetKind{
		ActionIAMServiceLinkedRoleCreated:   TargetRole,
		ActionIAMWorkloadRoleBindingCreated: TargetWorkloadRoleBinding,
		ActionIAMWorkloadRoleBindingRevoked: TargetWorkloadRoleBinding,
	} {
		event := Event{
			APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-service-role",
			TenantID: "account-example", Actor: ActorReference{Type: ActorUser, ID: "user-example"},
			Action: action, Target: TargetReference{Kind: target, ID: "target-example"}, Result: ResultSucceeded,
			IAMDecisionID: "decision-example", RequestDigest: "sha256:" + strings.Repeat("1", 64),
			RequestID: "request-example", CorrelationID: "correlation-example",
			OccurredAt: time.Date(2026, 9, 30, 1, 2, 3, 0, time.UTC),
		}
		if err := ValidateEventForSource(SourceIAM, event); err != nil {
			t.Fatalf("valid service-role fact %s rejected: %v", action, err)
		}
		if ValidateEventForSource(otherAuditSource(SourceIAM), event) == nil {
			t.Fatal("service-role fact accepted another source", action)
		}
		for name, mutate := range map[string]func(*Event){
			"missing decision":   func(candidate *Event) { candidate.IAMDecisionID = "" },
			"service actor":      func(candidate *Event) { candidate.Actor.Type = ActorServiceAccount },
			"system actor":       func(candidate *Event) { candidate.Actor.Type = ActorSystem },
			"wrong target":       func(candidate *Event) { candidate.Target.Kind = TargetPrincipal },
			"installation scope": func(candidate *Event) { candidate.TenantID, candidate.InstallationID = "", "installation-example" },
			"target namespace":   func(candidate *Event) { candidate.Target.TenantID = "account-other" },
		} {
			t.Run(string(action)+"/"+name, func(t *testing.T) {
				forged := event
				mutate(&forged)
				if ValidateEventForSource(SourceIAM, forged) == nil {
					t.Fatal("service-role fact accepted forged authority")
				}
			})
		}
	}
}

func TestAccessAnalyzerFactsRequireTenantUserDecisions(t *testing.T) {
	for _, action := range []Action{ActionIAMAccessAnalyzerCreated, ActionIAMAccessAnalyzerUpdated, ActionIAMAccessAnalyzerDispositionUpdated} {
		event := Event{
			APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-access-analyzer",
			TenantID: "account-example", Actor: ActorReference{Type: ActorUser, ID: "user-example"},
			Action: action, Target: TargetReference{Kind: TargetAccessAnalyzer, ID: "analyzer-example"}, Result: ResultSucceeded,
			IAMDecisionID: "decision-example", RequestDigest: "sha256:" + strings.Repeat("1", 64),
			RequestID: "request-example", CorrelationID: "request-example",
			OccurredAt: time.Date(2026, 10, 3, 1, 2, 3, 0, time.UTC),
		}
		if err := ValidateEventForSource(SourceIAM, event); err != nil {
			t.Fatalf("valid access analyzer fact %s rejected: %v", action, err)
		}
		for name, mutate := range map[string]func(*Event){
			"missing decision":   func(candidate *Event) { candidate.IAMDecisionID = "" },
			"service actor":      func(candidate *Event) { candidate.Actor.Type = ActorServiceAccount },
			"system actor":       func(candidate *Event) { candidate.Actor.Type = ActorSystem },
			"wrong target":       func(candidate *Event) { candidate.Target.Kind = TargetAccount },
			"installation scope": func(candidate *Event) { candidate.TenantID, candidate.InstallationID = "", "installation-example" },
			"target namespace":   func(candidate *Event) { candidate.Target.TenantID = "account-other" },
			"wrong result":       func(candidate *Event) { candidate.Result = ResultDenied },
		} {
			t.Run(string(action)+"/"+name, func(t *testing.T) {
				forged := event
				mutate(&forged)
				if ValidateEventForSource(SourceIAM, forged) == nil {
					t.Fatal("access analyzer fact accepted forged authority")
				}
			})
		}
	}
}

func TestAutomaticAccessKeyDispositionRequiresTenantAnalyzerSystemActor(t *testing.T) {
	event := Event{
		APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-access-key-disposition",
		TenantID: "account-example", Actor: ActorReference{Type: ActorSystem, ID: "iam.access-analyzer"},
		Action: ActionIAMAccessKeyAutomaticallyDisabled, Target: TargetReference{Kind: TargetAccessKey, ID: "key-example"}, Result: ResultSucceeded,
		RequestDigest: "sha256:" + strings.Repeat("3", 64), RequestID: "disposition-example", CorrelationID: "disposition-example",
		OccurredAt: time.Date(2026, 10, 3, 1, 2, 3, 0, time.UTC),
	}
	if err := ValidateEventForSource(SourceIAM, event); err != nil {
		t.Fatal("valid automatic access key disposition fact was rejected", err)
	}
	for name, mutate := range map[string]func(*Event){
		"user actor":       func(value *Event) { value.Actor = ActorReference{Type: ActorUser, ID: "user-example"} },
		"wrong system":     func(value *Event) { value.Actor.ID = "iam" },
		"decision":         func(value *Event) { value.IAMDecisionID = "decision-example" },
		"installation":     func(value *Event) { value.InstallationID, value.TenantID = "mxi-11111111111111111111111111111111", "" },
		"finding target":   func(value *Event) { value.Target.Kind = TargetAccessFinding },
		"different result": func(value *Event) { value.Result = ResultDenied },
	} {
		t.Run(name, func(t *testing.T) {
			changed := event
			mutate(&changed)
			if ValidateEventForSource(SourceIAM, changed) == nil {
				t.Fatal("automatic access key disposition accepted forged authority")
			}
		})
	}
}

func TestAccessFindingFactsRequireTenantAnalyzerSystemActor(t *testing.T) {
	for _, action := range []Action{ActionIAMAccessFindingDetected, ActionIAMAccessFindingResolved} {
		event := Event{
			APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-access-finding",
			TenantID: "account-example", Actor: ActorReference{Type: ActorSystem, ID: "iam.access-analyzer"},
			Action: action, Target: TargetReference{Kind: TargetAccessFinding, ID: "finding-example"}, Result: ResultSucceeded,
			RequestDigest: "sha256:" + strings.Repeat("1", 64), RequestID: "scan-example", CorrelationID: "scan-example",
			OccurredAt: time.Date(2026, 10, 3, 1, 2, 3, 0, time.UTC),
		}
		if err := ValidateEventForSource(SourceIAM, event); err != nil {
			t.Fatalf("valid %s access finding fact: %v", action, err)
		}
		for name, mutate := range map[string]func(*Event){
			"user actor":       func(value *Event) { value.Actor = ActorReference{Type: ActorUser, ID: "user-example"} },
			"wrong system":     func(value *Event) { value.Actor.ID = "iam" },
			"decision":         func(value *Event) { value.IAMDecisionID = "decision-example" },
			"installation":     func(value *Event) { value.InstallationID, value.TenantID = "mxi-11111111111111111111111111111111", "" },
			"analyzer target":  func(value *Event) { value.Target.Kind = TargetAccessAnalyzer },
			"different result": func(value *Event) { value.Result = ResultDenied },
		} {
			changed := event
			mutate(&changed)
			if ValidateEventForSource(SourceIAM, changed) == nil {
				t.Fatalf("%s accepted %s", action, name)
			}
		}
	}
}

func TestAccessFindingReviewFactsRequireTenantUserDecisions(t *testing.T) {
	for _, action := range []Action{ActionIAMAccessFindingArchived, ActionIAMAccessFindingUnarchived} {
		event := Event{
			APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-access-finding-review",
			TenantID: "account-example", Actor: ActorReference{Type: ActorUser, ID: "user-example"},
			Action: action, Target: TargetReference{Kind: TargetAccessFinding, ID: "finding-example"}, Result: ResultSucceeded,
			IAMDecisionID: "decision-example", RequestDigest: "sha256:" + strings.Repeat("2", 64),
			RequestID: "review-example", CorrelationID: "review-example",
			OccurredAt: time.Date(2026, 10, 3, 1, 2, 3, 0, time.UTC),
		}
		if err := ValidateEventForSource(SourceIAM, event); err != nil {
			t.Fatalf("valid %s access finding review fact: %v", action, err)
		}
		for name, mutate := range map[string]func(*Event){
			"missing decision": func(value *Event) { value.IAMDecisionID = "" },
			"system actor":     func(value *Event) { value.Actor = ActorReference{Type: ActorSystem, ID: "iam.access-analyzer"} },
			"wrong target":     func(value *Event) { value.Target.Kind = TargetAccessAnalyzer },
			"installation":     func(value *Event) { value.InstallationID, value.TenantID = "mxi-11111111111111111111111111111111", "" },
			"different result": func(value *Event) { value.Result = ResultDenied },
		} {
			changed := event
			mutate(&changed)
			if ValidateEventForSource(SourceIAM, changed) == nil {
				t.Fatalf("%s accepted %s", action, name)
			}
		}
	}
}

func TestServiceRoleSessionIssuanceRequiresExactServiceActor(t *testing.T) {
	event := Event{
		APIVersion: APIVersion, Kind: "AuditEvent", EventID: "event-service-session",
		TenantID: "account-example", Actor: ActorReference{Type: ActorServiceAccount, ID: "service-example"},
		Action: ActionIAMServiceRoleSessionIssued,
		Target: TargetReference{Kind: TargetRoleSession, ID: "role-session-example"}, Result: ResultSucceeded,
		RequestDigest: "sha256:" + strings.Repeat("2", 64), RequestID: "request-service-session",
		CorrelationID: "request-service-session", OccurredAt: time.Date(2026, 9, 30, 1, 2, 3, 0, time.UTC),
	}
	if err := ValidateEventForSource(SourceIAM, event); err != nil {
		t.Fatal("valid service role session issuance rejected", err)
	}
	for name, mutate := range map[string]func(*Event){
		"user actor":   func(candidate *Event) { candidate.Actor.Type = ActorUser },
		"system actor": func(candidate *Event) { candidate.Actor.Type = ActorSystem },
		"role actor": func(candidate *Event) {
			candidate.Actor = ActorReference{Type: ActorRole, ID: "role-example", RoleSession: &RoleSessionReference{SessionID: "role-session-source", SourceServicePrincipalID: "service-example"}}
		},
		"decision":           func(candidate *Event) { candidate.IAMDecisionID = "decision-forged" },
		"wrong target":       func(candidate *Event) { candidate.Target.Kind = TargetPrincipal },
		"installation scope": func(candidate *Event) { candidate.TenantID, candidate.InstallationID = "", "installation-example" },
		"target namespace":   func(candidate *Event) { candidate.Target.TenantID = "account-other" },
	} {
		t.Run(name, func(t *testing.T) {
			forged := event
			mutate(&forged)
			if ValidateEventForSource(SourceIAM, forged) == nil {
				t.Fatal("service role session issuance accepted forged authority")
			}
		})
	}
}

func TestAuditWireTypesHaveNoArbitraryPayloadEscapeHatch(t *testing.T) {
	roots := []reflect.Type{
		reflect.TypeOf(Event{}), reflect.TypeOf(AuditRecord{}), reflect.TypeOf(IngestionResult{}), reflect.TypeOf(IngestBatchRequest{}), reflect.TypeOf(IngestBatchResult{}),
		reflect.TypeOf(QueryRecordsRequest{}), reflect.TypeOf(RecordPage{}),
		reflect.TypeOf(VerifyChainRequest{}), reflect.TypeOf(ChainVerification{}),
		reflect.TypeOf(VerifyInstallationRequest{}), reflect.TypeOf(InstallationVerification{}),
	}
	seen := map[reflect.Type]bool{}
	for _, root := range roots {
		assertClosedAuditType(t, root, seen)
	}
}

func TestAuditOpenAPISecurityDerivesSourceAndTenantFromCredentials(t *testing.T) {
	document := loadAuditOpenAPI(t)
	paths := mustAuditObject(t, document["paths"], "paths")
	assertAuditSecurity(t, paths, "/v1/events", "ServiceCredential")
	assertAuditSecurity(t, paths, "/v1/events:ingestBatch", "ServiceCredential")
	assertAuditSecurity(t, paths, "/v1/records:query", "UserSession")
	assertAuditSecurity(t, paths, "/v1/integrity:verify", "UserSession")
	assertAuditSecurity(t, paths, "/v1/platform/records:query", "UserSession")
	assertAuditSecurity(t, paths, "/v1/platform/integrity:verify", "UserSession")
	assertAuditSecurity(t, paths, "/v1/installation:verify", "InstallationVerifier")

	schemas := auditOpenAPISchemas(t, document)
	eventProperties := mustAuditObject(t, mustAuditObject(t, schemas["Event"], "event schema")["properties"], "event properties")
	if _, exists := eventProperties["source"]; exists {
		t.Fatal("Audit event request exposes a caller-selected source")
	}
	for _, schemaName := range []string{"QueryRecordsRequest", "VerifyChainRequest"} {
		properties := mustAuditObject(t, mustAuditObject(t, schemas[schemaName], schemaName)["properties"], schemaName+" properties")
		for _, forbidden := range []string{"tenantId", "installationId", "organizationId", "subject", "source"} {
			if _, exists := properties[forbidden]; exists {
				t.Fatalf("%s exposes authority selector %q", schemaName, forbidden)
			}
		}
	}
	assertNoAuditAuthorityHeader(t, document)
}

func validAuditEvent(path string, source Source) func(*testing.T) {
	return func(t *testing.T) {
		value := decodeAuditExample[Event](t, path)
		if err := ValidateEventForSource(source, value); err != nil {
			t.Fatalf("validate %s: %v", path, err)
		}
	}
}

func validAuditExample[T any](path string, validate func(T) error) func(*testing.T) {
	return func(t *testing.T) {
		value := decodeAuditExample[T](t, path)
		if err := validate(value); err != nil {
			t.Fatalf("validate %s: %v", path, err)
		}
	}
}

func otherAuditSource(source Source) Source {
	if source == SourceIAM {
		return SourcePaaS
	}
	return SourceIAM
}

func assertClosedAuditType(t *testing.T, contract reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()
	for contract.Kind() == reflect.Pointer || contract.Kind() == reflect.Slice {
		if contract.Kind() == reflect.Slice && contract.Elem().Kind() == reflect.Uint8 {
			t.Fatalf("Audit wire contract contains raw bytes: %s", contract)
		}
		contract = contract.Elem()
	}
	if contract == reflect.TypeOf(time.Time{}) || seen[contract] {
		return
	}
	seen[contract] = true
	switch contract.Kind() {
	case reflect.Map, reflect.Interface:
		t.Fatalf("Audit wire contract contains arbitrary %s: %s", contract.Kind(), contract)
	case reflect.Struct:
		for index := range contract.NumField() {
			field := contract.Field(index)
			jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
			normalized := strings.ToLower(jsonName)
			for _, forbidden := range []string{"attributes", "body", "payload", "credential", "password", "secret", "native", "path"} {
				if normalized == forbidden || strings.HasSuffix(normalized, forbidden) {
					t.Fatalf("Audit wire contract contains forbidden field %s.%s", contract, field.Name)
				}
			}
			assertClosedAuditType(t, field.Type, seen)
		}
	}
}

func assertAuditSecurity(t *testing.T, paths map[string]any, path, scheme string) {
	t.Helper()
	pathObject := mustAuditObject(t, paths[path], path)
	operation := mustAuditObject(t, pathObject["post"], path+" operation")
	security, ok := operation["security"].([]any)
	if !ok || len(security) != 1 {
		t.Fatalf("%s security = %#v, want one requirement", path, operation["security"])
	}
	requirement := mustAuditObject(t, security[0], path+" security requirement")
	if len(requirement) != 1 || requirement[scheme] == nil {
		t.Fatalf("%s security = %#v, want only %s", path, requirement, scheme)
	}
}

func assertNoAuditAuthorityHeader(t *testing.T, value any) {
	t.Helper()
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			assertNoAuditAuthorityHeader(t, item)
		}
	case map[string]any:
		if typed["in"] == "header" {
			name, _ := typed["name"].(string)
			normalized := strings.ToLower(name)
			if strings.Contains(normalized, "tenant") || strings.Contains(normalized, "organization") ||
				strings.Contains(normalized, "source") || strings.Contains(normalized, "subject") {
				t.Fatalf("Audit OpenAPI exposes authority selector header %q", name)
			}
		}
		for _, child := range typed {
			assertNoAuditAuthorityHeader(t, child)
		}
	}
}
