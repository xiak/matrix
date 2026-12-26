// Command contractgen deterministically generates the committed Audit OpenAPI
// 3.1 document from executable Go contracts and explicit semantic overlays.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/api/internal/openapi31"
)

type object = openapi31.Object

var output = flag.String("output", "openapi.json", "generated OpenAPI output path")

func main() {
	flag.Parse()
	encoded, err := json.MarshalIndent(buildDocument(), "", "  ")
	if err != nil {
		fatalf("encode Audit OpenAPI: %v", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*output, encoded, 0o644); err != nil {
		fatalf("write %s: %v", *output, err)
	}
}

func buildDocument() object {
	return openapi31.Build(openapi31.Options{
		Title:    "Matrix Audit v1 contracts",
		Version:  "0.1.0",
		Security: []any{object{"UserSession": []string{}}},
		Paths:    buildPaths(),
		SecuritySchemes: object{
			"UserSession": object{
				"type": "http", "scheme": "bearer",
				"description": "Opaque IAM user session. Audit derives tenant and subject by calling IAM.",
			},
			"ServiceCredential": object{
				"type": "http", "scheme": "bearer",
				"description": "Opaque IAM service credential that determines the Audit event source.",
			},
			"InstallationVerifier": object{
				"type": "http", "scheme": "bearer",
				"description": "Narrow installation-verifier service credential authorized by IAM installation.verify.",
			},
		},
		Responses: object{
			"ProblemResponse": object{
				"description": "Normalized RFC 9457-style Audit problem.",
				"content": object{
					"application/problem+json": object{"schema": openapi31.Ref("Problem")},
				},
			},
		},
		Scalars:       scalarSchemas(),
		Enums:         enumSchemas(),
		Structs:       structContracts(),
		FieldOverlay:  fieldOverlay,
		SchemaOverlay: applySemanticOverlays,
	})
}

func buildPaths() object {
	return object{
		"/ready": object{"get": readOperation(
			"getAuditReadiness", "Get Audit readiness", "Readiness", []any{},
		)},
		"/v1/events": object{"post": ingestOperation()},
		"/v1/events:ingestBatch": object{"post": mutationOperation(
			"ingestAuditBatch", "Commit distinct IAM events for one chain atomically in request order",
			"IngestBatchRequest", "IngestBatchResult", "200", []any{object{"ServiceCredential": []string{}}},
		)},
		"/v1/sites:execute": object{"post": mutationOperation(
			"executeSiteControl", "Review, approve, revoke or verify a bound Linux file source",
			"SiteRequest", "SiteStatus", "200", []any{object{"UserSession": []string{}}},
		)},
		"/v1/exchange:execute": object{"post": mutationOperation(
			"executeEvidenceExchange", "Manage isolated delivery, recovery and read-only replay",
			"ExchangeRequest", "ExchangeStatus", "200", []any{object{"UserSession": []string{}}},
		)},
		"/v1/timeline:query": object{"post": mutationOperation(
			"queryAuditTimeline", "Read a fixed prefix of tenant installation and pipeline facts and IAM denials",
			"TimelineRequest", "TimelinePage", "200", []any{object{"UserSession": []string{}}},
		)},
		"/v1/records:query": object{"post": mutationOperation(
			"queryAuditRecords", "Query the IAM-derived tenant's Audit records",
			"QueryRecordsRequest", "RecordPage", "200",
			[]any{object{"UserSession": []string{}}},
		)},
		"/v1/integrity:verify": object{"post": mutationOperation(
			"verifyAuditChain", "Verify a bounded segment of the IAM-derived tenant's chain",
			"VerifyChainRequest", "ChainVerification", "200",
			[]any{object{"UserSession": []string{}}},
		)},
		"/v1/platform/records:query": object{"post": mutationOperation(
			"queryPlatformAuditRecords", "Query the IAM-derived installation's Audit records",
			"QueryRecordsRequest", "RecordPage", "200",
			[]any{object{"UserSession": []string{}}},
		)},
		"/v1/platform/integrity:verify": object{"post": mutationOperation(
			"verifyPlatformAuditChain", "Verify a bounded segment of the IAM-derived installation's chain",
			"VerifyChainRequest", "ChainVerification", "200",
			[]any{object{"UserSession": []string{}}},
		)},
		"/v1/installation:verify": object{"post": mutationOperation(
			"verifyInstallationAudit", "Verify the exact fixed PaaS probe Audit fact and chain",
			"VerifyInstallationRequest", "InstallationVerification", "200",
			[]any{object{"InstallationVerifier": []string{}}},
		)},
	}
}

func ingestOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "409", "413", "415", "422", "500", "503")
	responses["200"] = openapi31.JSONResponse("Equal event replay.", "IngestionResult")
	responses["201"] = openapi31.JSONResponse("New event accepted.", "IngestionResult")
	return object{
		"operationId": "ingestAuditEvent",
		"summary":     "Ingest a sanitized event from its authenticated source",
		"security":    []any{object{"ServiceCredential": []string{}}},
		"requestBody": openapi31.JSONRequestBody("Event"),
		"responses":   responses,
	}
}

func mutationOperation(
	operationID, summary, requestSchema, responseSchema, status string,
	security []any,
) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "409", "413", "415", "422", "500", "503")
	if requestSchema == "ExchangeRequest" {
		responses["429"] = openapi31.ProblemResponses("429")["429"]
	}
	responses[status] = openapi31.JSONResponse("Command completed.", responseSchema)
	return object{
		"operationId": operationID,
		"summary":     summary,
		"security":    security,
		"requestBody": openapi31.JSONRequestBody(requestSchema),
		"responses":   responses,
	}
}

func readOperation(operationID, summary, responseSchema string, security []any) object {
	responses := openapi31.ProblemResponses("500", "503")
	responses["200"] = openapi31.JSONResponse("Current authority state.", responseSchema)
	return object{
		"operationId": operationID,
		"summary":     summary,
		"security":    security,
		"responses":   responses,
	}
}

func scalarSchemas() object {
	id := object{
		"type": "string", "minLength": 1, "maxLength": 128,
		"pattern": `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`,
	}
	result := object{
		"Timestamp": object{
			"type": "string", "format": "date-time",
			"pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$`,
		},
		"ID": id,
		"Digest": object{
			"type": "string", "pattern": `^sha256:[0-9a-f]{64}$`,
		},
		"Cursor": object{
			"type": "string", "minLength": 64, "maxLength": 4096,
			"pattern": `^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$`,
		},
	}
	for _, name := range []string{"EventID", "TenantID", "ActorID", "DecisionID", "OperationID"} {
		result[name] = object{"allOf": []any{openapi31.Ref("ID")}}
	}
	return result
}

func enumSchemas() map[string][]string {
	sources := make([]string, 0, 3)
	targets := make([]string, 0, 12)
	results := make([]string, 0, 4)
	for _, action := range auditv1.AllActions() {
		contract, known := auditv1.ContractForAction(action)
		if !known {
			panic("Audit action has no contract: " + string(action))
		}
		sources = appendUnique(sources, string(contract.Source))
		targets = appendUnique(targets, string(contract.Target))
		for _, result := range contract.Results {
			results = appendUnique(results, string(result))
		}
	}
	return map[string][]string{
		"Source":                        sources,
		"ActorType":                     {string(auditv1.ActorUser), string(auditv1.ActorRole), string(auditv1.ActorServiceAccount), string(auditv1.ActorSystem)},
		"Action":                        openapi31.StringValues(auditv1.AllActions()),
		"TargetKind":                    targets,
		"Result":                        results,
		"IngestionOutcome":              {string(auditv1.IngestionAccepted), string(auditv1.IngestionDuplicate)},
		"RetentionPolicy":               {string(auditv1.RetentionIndefinite)},
		"VerificationState":             {string(auditv1.VerificationVerified)},
		"ReadinessState":                {string(auditv1.ReadinessReady), string(auditv1.ReadinessNotReady)},
		"InstallationVerificationState": {string(auditv1.InstallationVerificationPending), string(auditv1.InstallationVerificationVerified)},
	}
}

func structContracts() map[string]reflect.Type {
	return map[string]reflect.Type{
		"ActorReference":            openapi31.StructType[auditv1.ActorReference](),
		"RoleSessionReference":      openapi31.StructType[auditv1.RoleSessionReference](),
		"TargetReference":           openapi31.StructType[auditv1.TargetReference](),
		"Event":                     openapi31.StructType[auditv1.Event](),
		"AuditRecord":               openapi31.StructType[auditv1.AuditRecord](),
		"IngestionResult":           openapi31.StructType[auditv1.IngestionResult](),
		"IngestBatchRequest":        openapi31.StructType[auditv1.IngestBatchRequest](),
		"IngestBatchResult":         openapi31.StructType[auditv1.IngestBatchResult](),
		"SiteRequest":               openapi31.StructType[auditv1.SiteRequest](),
		"SiteStatus":                openapi31.StructType[auditv1.SiteStatus](),
		"SiteObservation":           openapi31.StructType[auditv1.SiteObservation](),
		"ExchangeData":              openapi31.StructType[auditv1.ExchangeData](),
		"ExchangeEvent":             openapi31.StructType[auditv1.ExchangeEvent](),
		"ExchangeRequest":           openapi31.StructType[auditv1.ExchangeRequest](),
		"ExchangeEventType":         openapi31.StructType[auditv1.ExchangeEventType](),
		"ExchangeRoute":             openapi31.StructType[auditv1.ExchangeRoute](),
		"ExchangeDelivery":          openapi31.StructType[auditv1.ExchangeDelivery](),
		"ExchangeReplay":            openapi31.StructType[auditv1.ExchangeReplay](),
		"ExchangeStatus":            openapi31.StructType[auditv1.ExchangeStatus](),
		"TimelineRequest":           openapi31.StructType[auditv1.TimelineRequest](),
		"TimelineEntry":             openapi31.StructType[auditv1.TimelineEntry](),
		"TimelinePage":              openapi31.StructType[auditv1.TimelinePage](),
		"QueryRecordsRequest":       openapi31.StructType[auditv1.QueryRecordsRequest](),
		"RecordPage":                openapi31.StructType[auditv1.RecordPage](),
		"VerifyChainRequest":        openapi31.StructType[auditv1.VerifyChainRequest](),
		"ChainVerification":         openapi31.StructType[auditv1.ChainVerification](),
		"VerifyInstallationRequest": openapi31.StructType[auditv1.VerifyInstallationRequest](),
		"InstallationVerification":  openapi31.StructType[auditv1.InstallationVerification](),
		"Readiness":                 openapi31.StructType[auditv1.Readiness](),
		"Problem":                   openapi31.StructType[auditv1.Problem](),
	}
}

func fieldOverlay(owner string, field reflect.StructField, jsonName string, base object) object {
	switch jsonName {
	case "id", "requestId", "correlationId", "installationId", "sessionId", "sourceUserId", "accessKeyId":
		if field.Type.Kind() == reflect.String {
			base = openapi31.Ref("ID")
		}
	case "requestDigest", "contentDigest", "previousHash", "recordHash", "firstPreviousHash", "lastRecordHash":
		base = openapi31.Ref("Digest")
	case "traceparent":
		base = object{
			"type": "string", "minLength": 55, "maxLength": 55,
			"pattern": `^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`,
		}
	case "cursor", "nextCursor":
		if owner == "TimelineRequest" || owner == "TimelinePage" {
			base = object{"type": "string", "pattern": `^t1\.[A-Za-z0-9_-]{48}$`}
		}
	case "pageSize":
		base["minimum"] = 1
		base["maximum"] = auditv1.MaxPageSize
	case "omittedRecordCount":
		base["minimum"] = 0
		base["maximum"] = auditv1.MaxPageSize
	case "maximumRecords", "recordCount":
		base["minimum"] = 1
		base["maximum"] = auditv1.MaxVerifyRecords
	case "sequence", "recordSequence", "fromSequence", "toSequence", "nextSequence", "schemaVersion":
		base["minimum"] = 1
	case "status":
		if owner == "Problem" {
			base["minimum"] = 400
			base["maximum"] = 599
		}
	case "type":
		if owner == "Problem" {
			base["format"] = "uri"
		}
	}
	return base
}

func applySemanticOverlays(schemas object) {
	kinds := map[string]string{
		"TimelinePage": "AuditTimelinePage",
		"Event":        "AuditEvent", "AuditRecord": "AuditRecord",
		"IngestBatchResult": "IngestBatchResult",
		"IngestionResult":   "IngestionResult", "RecordPage": "AuditRecordPage",
		"ChainVerification": "ChainVerification", "Readiness": "Readiness",
		"InstallationVerification": "InstallationVerification",
	}
	for owner, kind := range kinds {
		properties := schemas[owner].(object)["properties"].(object)
		if _, exists := properties["apiVersion"]; exists {
			properties["apiVersion"] = object{"const": auditv1.APIVersion}
		}
		properties["kind"] = object{"const": kind}
	}

	for owner, name := range map[string]string{"IngestBatchRequest": "events", "IngestBatchResult": "results"} {
		items := schemas[owner].(object)["properties"].(object)[name].(object)
		items["minItems"], items["maxItems"] = 1, auditv1.MaxIngestBatch
	}
	schemas["TimelinePage"].(object)["properties"].(object)["entries"].(object)["maxItems"] = auditv1.MaxPageSize
	entry := schemas["TimelineEntry"].(object)
	entry["properties"].(object)["resourceId"] = openapi31.Ref("ID")
	entry["oneOf"] = []any{
		timelineShape(auditv1.ActionIAMAuthorizationDecided, auditv1.ResultDenied, "decisionId"),
		timelineShape(auditv1.ActionManagedServiceInstallationCreated, auditv1.ResultAccepted, "resourceId", "operationId", "decisionId"),
		timelineShape(auditv1.ActionManagedServiceInstallationReady, auditv1.ResultSucceeded, "resourceId", "decisionId"),
		timelineShape(auditv1.ActionDevOpsPipelineRunCompleted, auditv1.ResultSucceeded, "resourceId", "operationId", "outcome", "reason"),
	}

	exchangeRules(schemas)

	eventRules, recordRules := actionRules()
	eventRules = append(eventRules, pipelineRunOutcomeRules()...)
	schemas["Event"].(object)["allOf"] = eventRules
	schemas["AuditRecord"].(object)["allOf"] = recordRules
	schemas["RecordPage"].(object)["properties"].(object)["records"].(object)["maxItems"] = auditv1.MaxPageSize

	verification := schemas["ChainVerification"].(object)
	verification["allOf"] = []any{
		object{
			"if":   object{"properties": object{"complete": object{"const": true}}, "required": []string{"complete"}},
			"then": object{"properties": object{"nextSequence": false}},
		},
		object{
			"if":   object{"properties": object{"complete": object{"const": false}}, "required": []string{"complete"}},
			"then": object{"required": []string{"nextSequence"}},
		},
	}
	for _, owner := range []string{"RecordPage", "ChainVerification"} {
		schemas[owner].(object)["oneOf"] = []any{
			object{"required": []string{"tenantId"}, "properties": object{"installationId": false}},
			object{"required": []string{"installationId"}, "properties": object{"tenantId": false}},
		}
	}
	schemas["ActorReference"].(object)["oneOf"] = []any{
		object{"properties": object{"type": object{"const": string(auditv1.ActorRole)}, "accessKeyId": false}, "required": []string{"roleSession"}},
		object{"properties": object{"type": object{"const": string(auditv1.ActorUser)}, "roleSession": false}},
		object{"properties": object{"type": object{"enum": []string{string(auditv1.ActorServiceAccount), string(auditv1.ActorSystem)}}, "roleSession": false, "accessKeyId": false}},
	}
	schemas["RoleSessionReference"].(object)["oneOf"] = []any{
		object{"required": []string{"sourceUserId"}, "properties": object{"sourceServicePrincipalId": false}},
		object{"required": []string{"sourceServicePrincipalId"}, "properties": object{"sourceUserId": false}},
	}

	installation := schemas["InstallationVerification"].(object)
	installation["allOf"] = []any{
		object{
			"if": object{
				"properties": object{"state": object{"const": string(auditv1.InstallationVerificationPending)}},
				"required":   []string{"state"},
			},
			"then": object{"properties": object{
				"eventId": false, "iamDecisionId": false, "recordSequence": false,
				"fromSequence": false, "toSequence": false, "recordHash": false,
			}},
		},
		object{
			"if": object{
				"properties": object{"state": object{"const": string(auditv1.InstallationVerificationVerified)}},
				"required":   []string{"state"},
			},
			"then": object{"required": []string{
				"eventId", "iamDecisionId", "recordSequence", "fromSequence", "toSequence", "recordHash",
			}},
		},
	}
}

func actionRules() (eventRules []any, recordRules []any) {
	for _, action := range auditv1.AllActions() {
		contract, known := auditv1.ContractForAction(action)
		if !known {
			panic("Audit action has no contract: " + string(action))
		}
		thenProperties := object{
			"target": object{
				"properties": object{"kind": object{"const": string(contract.Target)}},
				"required":   []string{"kind"},
			},
			"result": object{"enum": openapi31.StringValues(contract.Results)},
		}
		thenRequired := []string{}
		target := thenProperties["target"].(object)
		if action == auditv1.ActionIAMAccountRootCredentialsRecovered ||
			action == auditv1.ActionIAMTenantAdministratorRecovered ||
			action == auditv1.ActionIAMInstallationPrimaryCredentialsRecovered {
			target["required"] = []string{"kind", "tenantId"}
		} else {
			target["properties"].(object)["tenantId"] = false
		}
		if contract.UserActorRequired {
			thenProperties["actor"] = object{"properties": object{"type": object{"const": string(auditv1.ActorUser)}}}
		} else if contract.RoleActorRequired {
			thenProperties["actor"] = object{"properties": object{"type": object{"const": string(auditv1.ActorRole)}}}
		} else if contract.ServiceActorRequired {
			thenProperties["actor"] = object{"properties": object{"type": object{"const": string(auditv1.ActorServiceAccount)}}}
		} else if !contract.RoleActorPermitted {
			thenProperties["actor"] = object{"properties": object{"type": object{"enum": []string{string(auditv1.ActorUser), string(auditv1.ActorServiceAccount), string(auditv1.ActorSystem)}}}}
		}
		if contract.PlatformOnly {
			thenRequired = append(thenRequired, "installationId")
			thenProperties["tenantId"] = false
			if len(contract.SystemActorIDs) == 0 {
				thenProperties["actor"] = object{"properties": object{"type": object{"const": string(auditv1.ActorUser)}}}
			}
		} else {
			thenRequired = append(thenRequired, "tenantId")
			thenProperties["installationId"] = false
		}
		if len(contract.SystemActorIDs) > 0 {
			actorIDSchema := object{"enum": openapi31.StringValues(contract.SystemActorIDs)}
			if len(contract.SystemActorIDs) == 1 {
				actorIDSchema = object{"const": string(contract.SystemActorIDs[0])}
			}
			thenProperties["actor"] = object{"properties": object{
				"type": object{"const": string(auditv1.ActorSystem)},
				"id":   actorIDSchema,
			}}
		}
		if !contract.AccessKeyActorPermitted {
			actor, exists := thenProperties["actor"].(object)
			if !exists {
				actor = object{"properties": object{}}
				thenProperties["actor"] = actor
			}
			actor["properties"].(object)["accessKeyId"] = false
		}
		if contract.IAMDecisionRequired {
			thenRequired = append(thenRequired, "iamDecisionId")
		} else if !contract.IAMDecisionPermitted {
			thenProperties["iamDecisionId"] = false
		}
		if contract.OperationRequired {
			thenRequired = append(thenRequired, "operationId")
		} else {
			thenProperties["operationId"] = false
		}
		if contract.OutcomeRequired {
			thenRequired = append(thenRequired, "outcome", "reason")
		} else {
			thenProperties["outcome"] = false
			thenProperties["reason"] = false
		}
		then := object{"properties": thenProperties}
		if len(thenRequired) > 0 {
			then["required"] = thenRequired
		}
		eventRules = append(eventRules, object{
			"if": object{
				"properties": object{"action": object{"const": string(action)}},
				"required":   []string{"action"},
			},
			"then": then,
		})
		recordRules = append(recordRules, object{
			"if": object{
				"properties": object{
					"event": object{
						"properties": object{"action": object{"const": string(action)}},
						"required":   []string{"action"},
					},
				},
				"required": []string{"event"},
			},
			"then": object{
				"properties": object{"source": object{"const": string(contract.Source)}},
			},
		})
	}
	return eventRules, recordRules
}

func pipelineRunOutcomeRules() []any {
	failureReasons := []any{
		string(auditv1.ReasonSourceUnavailable), string(auditv1.ReasonCommitMismatch),
		string(auditv1.ReasonExecutorUnavailable), string(auditv1.ReasonVerificationFailed),
		string(auditv1.ReasonDeadlineExceeded), string(auditv1.ReasonReportUnavailable),
		string(auditv1.ReasonReportConflict),
	}
	pairs := []struct {
		outcome auditv1.Outcome
		reasons []any
	}{
		{auditv1.OutcomeSucceeded, []any{string(auditv1.ReasonCompleted)}},
		{auditv1.OutcomeFailed, failureReasons},
		{auditv1.OutcomeCancelled, []any{string(auditv1.ReasonCancelled)}},
		{auditv1.OutcomeManualIntervention, []any{string(auditv1.ReasonReconciliationExhausted)}},
	}
	rules := make([]any, 0, len(pairs))
	for _, pair := range pairs {
		rules = append(rules, object{
			"if": object{
				"properties": object{"outcome": object{"const": string(pair.outcome)}},
				"required":   []string{"outcome"},
			},
			"then": object{"properties": object{"reason": object{"enum": pair.reasons}}},
		})
	}
	return rules
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func fatalf(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", arguments...)
	os.Exit(1)
}

func timelineShape(action auditv1.Action, result auditv1.Result, fields ...string) object {
	properties := object{"action": object{"const": action}, "result": object{"const": result},
		"resourceId": false, "operationId": false, "decisionId": false, "outcome": false, "reason": false}
	for _, field := range fields {
		properties[field] = true
	}
	if action == auditv1.ActionDevOpsPipelineRunCompleted {
		properties["outcome"] = object{"enum": []string{"SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"}}
		return object{"properties": properties, "required": fields, "allOf": pipelineRunOutcomeRules()}
	}
	return object{"properties": properties, "required": fields}
}

func exchangeRules(schemas object) {
	properties := func(name string) object { return schemas[name].(object)["properties"].(object) }
	request := properties("ExchangeRequest")
	request["command"] = object{"enum": []string{"status", "register", "verify", "preview", "approve", "activate", "collect", "send", "reconcile", "pause", "resume", "revoke", "requestRedrive", "approveRedrive", "redrive", "startReplay", "advanceReplay", "cancelReplay"}}
	request["subscription"] = object{"type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}$"}
	properties("ExchangeRoute")["id"] = request["subscription"]
	properties("ExchangeRoute")["epoch"] = object{"type": "integer", "minimum": 1, "maximum": 9007199254740991}
	properties("ExchangeRoute")["digest"] = object{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	request["ratePerSecond"] = object{"type": "integer", "minimum": 1, "maximum": 100}
	request["replayLimit"] = object{"type": "integer", "minimum": 1, "maximum": 1000}
	request["replayId"] = openapi31.Ref("ID")
	properties("ExchangeStatus")["subscription"] = request["subscription"]
	properties("ExchangeStatus")["subscriptions"] = object{"type": "array", "items": request["subscription"], "maxItems": 16}
	properties("ExchangeStatus")["routes"].(object)["maxItems"] = 16
	properties("ExchangeStatus")["ratePerSecond"] = request["ratePerSecond"]
	properties("ExchangeReplay")["state"] = object{"enum": []string{"RUNNING", "COMPLETE", "CANCELLED", "EXPIRED", "INVALIDATED"}}
	properties("ExchangeDelivery")["redrive"] = object{"enum": []string{"REQUESTED", "APPROVED"}}
	properties("ExchangeDelivery")["failure"] = object{"enum": []string{"RECEIPT_MISSING", "RETRY_EXHAUSTED", "CONTENT_MISMATCH", "TRANSPORT_UNAVAILABLE", "RECEIVER_UNAVAILABLE"}}
	request["producer"] = object{"enum": []string{"PAAS", "DEVOPS"}}
	request["destination"] = object{"const": "timeline.v1"}
	properties("ExchangeStatus")["eventTypes"].(object)["maxItems"] = 64
	request["subjectPrefix"] = object{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}
	request["deliveryId"] = openapi31.Ref("ID")
	properties("ExchangeStatus")["producer"] = request["producer"]
	properties("ExchangeStatus")["deliveries"].(object)["maxItems"] = 25
	properties("ExchangeDelivery")["state"] = object{"enum": []string{"PENDING", "UNKNOWN", "CONFIRMED", "QUARANTINED", "DEAD"}}
	e := properties("ExchangeEvent")
	e["specversion"] = object{"const": "1.0"}
	e["datacontenttype"] = object{"const": "application/json"}
	e["source"] = object{"type": "string", "pattern": "^urn:matrix:source:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}
	id := object{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}
	e["id"] = id
	var variants []any
	var types []string
	seen := map[auditv1.Action]bool{}
	seenTypes := map[string]bool{}
	for _, offer := range auditv1.ExchangePublications() {
		contract, ok := auditv1.ContractForAction(offer.Action)
		if !ok || len(contract.Results) != 1 || seen[offer.Action] || seenTypes[offer.Event.Type] || offer.Event.Label == "" {
			panic("ambiguous event publication")
		}
		seen[offer.Action], seenTypes[offer.Event.Type] = true, true
		types = append(types, offer.Event.Type)
		props := object{"result": object{"const": string(contract.Results[0])}, "operationRef": false, "outcome": false, "reason": false}
		fields := []string{"result"}
		data := object{"properties": props}
		switch offer.Fields {
		case auditv1.ResultOnly:
		case auditv1.OperationReference:
			props["operationRef"] = id
			fields = append(fields, "operationRef")
		case auditv1.PipelineOutcome:
			props["outcome"] = object{"enum": []string{"SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"}}
			delete(props, "reason")
			data["allOf"] = pipelineRunOutcomeRules()
			fields = append(fields, "outcome", "reason")
		default:
			panic("unsupported export fields")
		}
		data["required"] = fields
		variants = append(variants, object{"properties": object{
			"type": object{"const": offer.Event.Type}, "dataschema": object{"const": offer.Schema},
			"subject": object{"type": "string", "pattern": "^" + offer.Subject + "/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"},
			"data":    data,
		}})
	}
	request["eventType"] = object{"enum": types}
	properties("ExchangeEventType")["type"] = request["eventType"]
	schemas["ExchangeEvent"].(object)["oneOf"] = variants
}
