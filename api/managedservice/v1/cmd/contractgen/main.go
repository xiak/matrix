package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"strings"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/api/internal/openapi31"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
)

type object = openapi31.Object

func main() {
	output := flag.String("output", "", "output path")
	flag.Parse()
	if *output == "" {
		fatalf("output is required")
	}
	encoded, err := json.MarshalIndent(buildDocument(), "", "  ")
	if err != nil {
		fatalf("encode OpenAPI: %v", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*output, encoded, 0o644); err != nil {
		fatalf("write OpenAPI: %v", err)
	}
}

func buildDocument() object {
	document := openapi31.Build(openapi31.Options{
		Title: "Matrix Managed Service API", Version: "v1",
		Security: []any{object{"bearerAuth": []any{}}},
		Paths:    paths(),
		SecuritySchemes: object{
			"bearerAuth": object{"type": "http", "scheme": "bearer"},
		},
		Parameters: object{
			"IdempotencyKey": object{
				"name": "Idempotency-Key", "in": "header", "required": true,
				"schema": openapi31.Ref("ID"),
			},
			"OfferingID": openapi31.PathIDParameter("offeringId"),
			"ServiceID": object{
				"name": "serviceId", "in": "path", "required": true,
				"schema": openapi31.Ref("Name"),
			},
			"RegionID":           openapi31.PathIDParameter("regionId"),
			"QuotaEntitlementID": openapi31.PathIDParameter("quotaEntitlementId"),
			"InstallationID": object{
				"name": "installationId", "in": "path", "required": true,
				"schema": openapi31.Ref("Name"),
			},
			"BindingID": openapi31.PathIDParameter("bindingId"),
			"CommandType": object{
				"name": "commandType", "in": "path", "required": true,
				"schema": openapi31.Ref("CommandType"),
			},
		},
		Responses: object{
			"ProblemResponse": object{
				"description": "Normalized managed-service problem.",
				"content":     object{"application/problem+json": object{"schema": openapi31.Ref("Problem")}},
			},
		},
		Scalars: object{
			"ID": object{
				"type": "string", "minLength": 1, "maxLength": 128,
				"pattern": `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`,
			},
			"Name": object{
				"type": "string", "minLength": 2, "maxLength": 63,
				"pattern": `^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$`,
			},
			"Timestamp": object{
				"type": "string", "format": "date-time",
				"pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$`,
			},
			"Digest": object{
				"type": "string", "minLength": 71, "maxLength": 71,
				"pattern": `^sha256:[0-9a-f]{64}$`,
			},
		},
		Enums: map[string][]string{
			"Action":                        {string(iamv1.ActionManagedServiceActivationActivate)},
			"ResourceKind":                  {string(iamv1.ResourceServiceActivation)},
			"CapabilityRestriction":         {string(iamv1.CapabilityAuthorityRequired)},
			"ServiceDefinitionState":        {string(managedservicev1.ServiceDefinitionAvailable), string(managedservicev1.ServiceDefinitionUnavailable)},
			"ServiceActivationPrerequisite": {string(managedservicev1.ServiceActivationPermissionOnly)},
			"OfferingState":                 {string(managedservicev1.OfferingAvailable), string(managedservicev1.OfferingUnavailable)},
			"RegionProfile":                 {string(managedservicev1.RegionLocalMachine)},
			"RegionState":                   {string(managedservicev1.RegionReady), string(managedservicev1.RegionStale), string(managedservicev1.RegionUnavailable)},
			"InstallationPhase": {
				string(managedservicev1.InstallationPending), string(managedservicev1.InstallationProvisioning),
				string(managedservicev1.InstallationReady), string(managedservicev1.InstallationFailed),
				string(managedservicev1.InstallationRollbackFailed), string(managedservicev1.InstallationTerminationPending),
				string(managedservicev1.InstallationTerminating), string(managedservicev1.InstallationTerminationFailed),
				string(managedservicev1.InstallationTerminated),
			},
			"InstallationOperationKind": {string(managedservicev1.InstallationOperationProvision), string(managedservicev1.InstallationOperationTerminate)},
			"CommandType": {
				string(managedservicev1.CommandQuotaActivate), string(managedservicev1.CommandInstallationCreate),
				string(managedservicev1.CommandInstallationTerminate), string(managedservicev1.CommandServiceRoleBind),
				string(managedservicev1.CommandServiceRoleUnbind),
			},
			"CommandState": {
				string(managedservicev1.CommandInProgress), string(managedservicev1.CommandSucceeded),
				string(managedservicev1.CommandFailed),
			},
			"CommandTargetKind": {
				string(managedservicev1.CommandTargetQuotaEntitlement),
				string(managedservicev1.CommandTargetServiceInstallation),
			},
			"WorkloadRoleBindingStatus": {string(iamv1.WorkloadRoleBindingActive), string(iamv1.WorkloadRoleBindingRevoked)},
			"ErrorCode": {
				string(managedservicev1.ErrorInvalidArgument), string(managedservicev1.ErrorUnauthenticated),
				string(managedservicev1.ErrorPermissionDenied), string(managedservicev1.ErrorIdentityUnavailable),
				string(managedservicev1.ErrorNotFound), string(managedservicev1.ErrorAlreadyExists),
				string(managedservicev1.ErrorIdempotencyConflict), string(managedservicev1.ErrorQuotaExhausted),
				string(managedservicev1.ErrorRegionUnavailable), string(managedservicev1.ErrorInternal),
				string(managedservicev1.ErrorDependencyUnavailable), string(managedservicev1.ErrorDependencyInUse),
				string(managedservicev1.ErrorServiceRoleConflict),
				string(managedservicev1.ErrorResourceStateConflict),
			},
		},
		Structs: structs(), FieldOverlay: fieldOverlay, SchemaOverlay: schemaOverlay,
	})
	document["servers"] = []any{object{"url": "/managed-services"}}
	return document
}

func paths() object {
	return object{
		"/v1/services": object{
			"get": readOperation("listServices", "List trusted service definitions.", "ServiceDefinitionList"),
		},
		"/v1/services/{serviceId}": object{
			"get": readResourceOperation("getService", "Read one trusted service definition.", "ServiceID", "ServiceDefinition"),
		},
		"/v1/service-activations": object{
			"get":  readOperation("listServiceActivations", "List current Account service activations.", "ServiceActivationList"),
			"post": mutationOperation("activateService", "Activate one exact service definition for the current Account.", "ActivateServiceRequest", "ServiceActivation", "201"),
		},
		"/v1/service-activations/{serviceId}": object{
			"get": readResourceOperation("getServiceActivation", "Read one current Account service activation.", "ServiceID", "ServiceActivation"),
		},
		"/v1/offerings": object{
			"get": readOperation("listServiceOfferings", "List the closed service catalog.", "ServiceOfferingList"),
		},
		"/v1/offerings/{offeringId}": object{
			"get": readResourceOperation("getServiceOffering", "Read one closed service offering.", "OfferingID", "ServiceOffering"),
		},
		"/v1/regions": object{
			"get": readOperation("listRegions", "List eligible operator-owned regions.", "RegionList"),
		},
		"/v1/regions/{regionId}": object{
			"get": readResourceOperation("getRegion", "Read one eligible operator-owned region.", "RegionID", "Region"),
		},
		"/v1/quota-entitlements": object{
			"get":  readOperation("listQuotaEntitlements", "List organization quota entitlements.", "QuotaEntitlementList"),
			"post": mutationOperation("activateQuota", "Activate a bounded product entitlement.", "ActivateQuotaRequest", "QuotaEntitlement", "201"),
		},
		"/v1/quota-entitlements/{quotaEntitlementId}": object{
			"get": readResourceOperation("getQuotaEntitlement", "Read one organization quota entitlement.", "QuotaEntitlementID", "QuotaEntitlement"),
		},
		"/v1/service-installations": object{
			"get":  readOperation("listServiceInstallations", "List organization service installations.", "ServiceInstallationList"),
			"post": mutationOperation("createServiceInstallation", "Reserve quota and submit an installation.", "CreateInstallationRequest", "ServiceInstallation", "202"),
		},
		"/v1/service-installations/{installationId}": object{
			"get": readResourceOperation("getServiceInstallation", "Read one organization service installation.", "InstallationID", "ServiceInstallation"),
		},
		"/v1/service-installations/{installationId}/operation": object{
			"get": readResourceOperation("getInstallationOperation", "Read the current installation Operation.", "InstallationID", "InstallationOperation"),
		},
		"/v1/service-installations/{installationId}/termination": object{
			"post": resourceActionOperation(
				"terminateServiceInstallation", "Submit idempotent destruction of one installation and its protected data.",
				"InstallationID", "ServiceInstallation",
			),
		},
		"/v1/service-installations/{installationId}/service-role-bindings": object{
			"post": resourceMutationOperation(
				"bindServiceRole", "Bind an exact release-owned service Role template to this installation.",
				"InstallationID", "BindServiceRoleRequest", "ServiceRoleBindingReceipt",
			),
		},
		"/v1/service-installations/{installationId}/service-role-bindings/{bindingId}": object{
			"delete": resourceMutationOperationWithParameters(
				"unbindServiceRole", "Revoke one exact service Role binding from this installation.",
				[]string{"InstallationID", "BindingID"}, "UnbindServiceRoleRequest", "ServiceRoleUnbindingReceipt",
			),
		},
		"/v1/command-results/{commandType}": object{
			"get": readResourceOperation(
				"listManagedServiceCommandResults",
				"List recent non-secret results for one closed command type and the current Account identity.",
				"CommandType", "CommandResultList",
			),
		},
	}
}

func readOperation(operationID, summary, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "500", "503", "504")
	responses["200"] = openapi31.JSONResponse("Current organization-scoped collection.", responseSchema)
	return object{"operationId": operationID, "summary": summary, "responses": responses}
}

func readResourceOperation(operationID, summary, parameter, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "500", "503", "504")
	responses["200"] = openapi31.JSONResponse("Current organization-scoped resource.", responseSchema)
	return object{
		"operationId": operationID, "summary": summary,
		"parameters": []any{openapi31.ComponentRef("#/components/parameters/" + parameter)},
		"responses":  responses,
	}
}

func mutationOperation(operationID, summary, requestSchema, responseSchema, createdStatus string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "409", "415", "500", "503", "504")
	responses["200"] = openapi31.JSONResponse("Equal idempotent replay.", responseSchema)
	responses[createdStatus] = openapi31.JSONResponse("Durable managed-service result.", responseSchema)
	return object{
		"operationId": operationID, "summary": summary,
		"parameters":  []any{openapi31.ComponentRef("#/components/parameters/IdempotencyKey")},
		"requestBody": openapi31.JSONRequestBody(requestSchema), "responses": responses,
	}
}

func resourceMutationOperation(operationID, summary, parameter, requestSchema, responseSchema string) object {
	return resourceMutationOperationWithParameters(operationID, summary, []string{parameter}, requestSchema, responseSchema)
}

func resourceActionOperation(operationID, summary, parameter, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "409", "500", "503", "504")
	responses["200"] = openapi31.JSONResponse("Equal idempotent replay.", responseSchema)
	responses["202"] = openapi31.JSONResponse("Durable asynchronous resource transition.", responseSchema)
	return object{
		"operationId": operationID, "summary": summary,
		"parameters": []any{
			openapi31.ComponentRef("#/components/parameters/" + parameter),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
		},
		"responses": responses,
	}
}

func resourceMutationOperationWithParameters(operationID, summary string, parameters []string, requestSchema, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "409", "415", "500", "503", "504")
	responses["200"] = openapi31.JSONResponse("Durable service Role binding or equal idempotent replay.", responseSchema)
	operationParameters := make([]any, 0, len(parameters)+1)
	for _, parameter := range parameters {
		operationParameters = append(operationParameters, openapi31.ComponentRef("#/components/parameters/"+parameter))
	}
	operationParameters = append(operationParameters, openapi31.ComponentRef("#/components/parameters/IdempotencyKey"))
	return object{
		"operationId": operationID, "summary": summary,
		"parameters":  operationParameters,
		"requestBody": openapi31.JSONRequestBody(requestSchema), "responses": responses,
	}
}

func structs() map[string]reflect.Type {
	return map[string]reflect.Type{
		"QuotaShape":                   openapi31.StructType[managedservicev1.QuotaShape](),
		"ServiceDefinitionReference":   openapi31.StructType[managedservicev1.ServiceDefinitionReference](),
		"ServiceDefinition":            openapi31.StructType[managedservicev1.ServiceDefinition](),
		"ServiceDefinitionList":        openapi31.StructType[managedservicev1.ServiceDefinitionList](),
		"ResourceReference":            openapi31.StructType[iamv1.ResourceReference](),
		"ActionCapability":             openapi31.StructType[iamv1.ActionCapability](),
		"ServiceActivation":            openapi31.StructType[managedservicev1.ServiceActivation](),
		"ServiceActivationList":        openapi31.StructType[managedservicev1.ServiceActivationList](),
		"ServiceOffering":              openapi31.StructType[managedservicev1.ServiceOffering](),
		"ServiceOfferingList":          openapi31.StructType[managedservicev1.ServiceOfferingList](),
		"RegionCapacity":               openapi31.StructType[managedservicev1.RegionCapacity](),
		"Region":                       openapi31.StructType[managedservicev1.Region](),
		"RegionList":                   openapi31.StructType[managedservicev1.RegionList](),
		"QuotaEntitlement":             openapi31.StructType[managedservicev1.QuotaEntitlement](),
		"QuotaEntitlementList":         openapi31.StructType[managedservicev1.QuotaEntitlementList](),
		"InstallationOperation":        openapi31.StructType[managedservicev1.InstallationOperation](),
		"ServiceInstallation":          openapi31.StructType[managedservicev1.ServiceInstallation](),
		"ServiceInstallationList":      openapi31.StructType[managedservicev1.ServiceInstallationList](),
		"CommandTargetReference":       openapi31.StructType[managedservicev1.CommandTargetReference](),
		"CommandResult":                openapi31.StructType[managedservicev1.CommandResult](),
		"CommandResultList":            openapi31.StructType[managedservicev1.CommandResultList](),
		"ActivateQuotaRequest":         openapi31.StructType[managedservicev1.ActivateQuotaRequest](),
		"ActivateServiceRequest":       openapi31.StructType[managedservicev1.ActivateServiceRequest](),
		"CreateInstallationRequest":    openapi31.StructType[managedservicev1.CreateInstallationRequest](),
		"ElasticsearchReference":       openapi31.StructType[managedservicev1.ElasticsearchReference](),
		"ServiceRoleTemplateReference": openapi31.StructType[iamv1.ServiceRoleTemplateReference](),
		"BindServiceRoleRequest":       openapi31.StructType[managedservicev1.BindServiceRoleRequest](),
		"ServiceRoleBindingReceipt":    openapi31.StructType[managedservicev1.ServiceRoleBindingReceipt](),
		"UnbindServiceRoleRequest":     openapi31.StructType[managedservicev1.UnbindServiceRoleRequest](),
		"ServiceRoleUnbindingReceipt":  openapi31.StructType[managedservicev1.ServiceRoleUnbindingReceipt](),
		"FieldViolation":               openapi31.StructType[managedservicev1.FieldViolation](),
		"Problem":                      openapi31.StructType[managedservicev1.Problem](),
	}
}

func fieldOverlay(owner string, field reflect.StructField, jsonName string, base object) object {
	if owner == "ElasticsearchReference" && field.Name == "InstallationID" {
		return openapi31.Ref("Name")
	}
	if (owner == "CreateInstallationRequest" || owner == "ServiceInstallation") && field.Name == "ID" {
		return openapi31.Ref("Name")
	}
	if (owner == "ServiceDefinition" || owner == "ServiceDefinitionReference") && field.Name == "ID" {
		return openapi31.Ref("Name")
	}
	if jsonName == "id" || strings.HasSuffix(jsonName, "Id") || strings.HasSuffix(jsonName, "Reference") {
		return openapi31.Ref("ID")
	}
	if field.Name == "ResourceVersion" {
		base["minimum"] = 1
	}
	if field.Name == "Revision" || owner == "ServiceRoleTemplateReference" && field.Name == "Version" {
		base["minimum"] = 1
	}
	if field.Name == "ContentDigest" {
		return openapi31.Ref("Digest")
	}
	if strings.HasSuffix(field.Name, "Count") {
		base["maximum"] = 100
	}
	if field.Name == "InstanceCount" || field.Name == "PurchasedCount" {
		base["minimum"] = 1
	}
	return base
}

func schemaOverlay(schemas object) {
	for _, name := range []string{"CreateInstallationRequest", "ServiceInstallation"} {
		schema := schemas[name].(object)
		schema["if"] = object{"properties": object{"offeringId": object{"const": managedservicev1.KibanaOfferingID}}}
		schema["then"] = object{"required": []string{"elasticsearch"}}
		schema["else"] = object{
			"if":   object{"properties": object{"offeringId": object{"const": managedservicev1.LogstashOfferingID}}},
			"then": object{}, "else": object{"properties": object{"elasticsearch": false}},
		}
	}
	for name, kind := range map[string]string{
		"ServiceDefinitionList": "ServiceDefinitionList", "ServiceActivationList": "ServiceActivationList",
		"ServiceOfferingList": "ServiceOfferingList", "RegionList": "RegionList",
		"QuotaEntitlementList": "QuotaEntitlementList", "ServiceInstallationList": "ServiceInstallationList",
		"CommandResultList": "ManagedServiceCommandResultList",
	} {
		properties := schemas[name].(object)["properties"].(object)
		properties["kind"] = object{"const": kind}
	}
	for _, name := range []string{"ServiceDefinitionList", "ServiceActivationList", "ServiceOfferingList", "RegionList", "QuotaEntitlementList", "ServiceInstallationList"} {
		properties := schemas[name].(object)["properties"].(object)
		properties["items"].(object)["maxItems"] = 1000
	}
	commandList := schemas["CommandResultList"].(object)["properties"].(object)
	commandList["items"].(object)["maxItems"] = 100
	commandResult := schemas["CommandResult"].(object)["properties"].(object)
	commandResult["kind"] = object{"const": "ManagedServiceCommandResult"}
	schemas["ServiceDefinitionList"].(object)["properties"].(object)["items"].(object)["maxItems"] = iamv1.MaxAuthorizationBatchItems
	resource := schemas["ResourceReference"].(object)["properties"].(object)
	resource["kind"] = object{"const": string(iamv1.ResourceServiceActivation)}
	resource["id"] = object{"const": "collection"}
	schemas["ActionCapability"].(object)["oneOf"] = []any{
		object{"properties": object{"available": object{"const": true}, "restrictionReason": false}},
		object{"required": []string{"restrictionReason"}, "properties": object{
			"available":         object{"const": false},
			"restrictionReason": object{"const": string(iamv1.CapabilityAuthorityRequired)},
		}},
	}
	properties := schemas["ServiceOffering"].(object)["properties"].(object)
	properties["quotaShapes"].(object)["minItems"] = 1
	properties["quotaShapes"].(object)["maxItems"] = 16
	receipt := schemas["ServiceRoleBindingReceipt"].(object)["properties"].(object)
	receipt["kind"] = object{"const": "ServiceRoleBindingReceipt"}
	receipt["resourceVersion"] = object{"const": 1}
	receipt["status"] = object{"const": string(iamv1.WorkloadRoleBindingActive)}
	schemas["UnbindServiceRoleRequest"].(object)["properties"].(object)["resourceVersion"] = object{"const": 1}
	unbinding := schemas["ServiceRoleUnbindingReceipt"].(object)["properties"].(object)
	unbinding["kind"] = object{"const": "ServiceRoleUnbindingReceipt"}
	unbinding["resourceVersion"] = object{"const": 2}
	unbinding["status"] = object{"const": string(iamv1.WorkloadRoleBindingRevoked)}
}

func fatalf(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", arguments...)
	os.Exit(1)
}
