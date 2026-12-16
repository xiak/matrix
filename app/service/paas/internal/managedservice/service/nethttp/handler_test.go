package nethttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/domain"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/port"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/usecase"
)

func TestServiceCatalogAndActivationUseExactActorRelativeContracts(t *testing.T) {
	definitions := domain.SupportedCatalog().ListServices()
	now := time.Date(2026, 10, 12, 8, 0, 0, 0, time.UTC)
	activation := managedservicev1.ServiceActivation{
		Service: managedservicev1.ServiceDefinitionReference{
			ID: definitions[0].ID, Revision: definitions[0].Revision, ContentDigest: definitions[0].ContentDigest,
		},
		ResourceVersion: 1, ActivatedAt: now,
	}
	workflow := &stubWorkflow{
		services:   managedservicev1.ServiceDefinitionList{Kind: "ServiceDefinitionList", Items: definitions},
		activation: activation,
	}
	authorizer := &stubAuthorizer{}
	handler := testHandler(t, authorizer, workflow)

	list := httptest.NewRequest(http.MethodGet, "/managed-services/v1/services", nil)
	list.Header.Set("Authorization", "Bearer session-secret")
	listResponse := httptest.NewRecorder()
	handler.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusOK || authorizer.request.Action != port.AuthorizeServiceDefinitionRead ||
		authorizer.request.Resource.Kind != port.ResourceServiceDefinition ||
		len(authorizer.batchRequest.Requests) != len(definitions) {
		t.Fatalf("catalog status=%d authorization=%#v batch=%#v body=%s",
			listResponse.Code, authorizer.request, authorizer.batchRequest, listResponse.Body.String())
	}
	capabilityRequest := authorizer.decisionRequest
	var catalog managedservicev1.ServiceDefinitionList
	if capabilityRequest.Action != port.AuthorizeServiceActivationActivate ||
		capabilityRequest.Resource != (port.ResourceReference{Kind: port.ResourceServiceActivation, ID: "collection"}) ||
		capabilityRequest.ResourceMode != iamv1.AuthorizationResourceCollection ||
		capabilityRequest.CollectionUsage != iamv1.AuthorizationCollectionCreate ||
		json.Unmarshal(listResponse.Body.Bytes(), &catalog) != nil ||
		managedservicev1.ValidateServiceDefinitionList(catalog) != nil || !catalog.ActivationCapability.Available {
		t.Fatalf("catalog capability request=%#v response=%s", capabilityRequest, listResponse.Body.String())
	}

	body, err := json.Marshal(managedservicev1.ActivateServiceRequest{Service: activation.Service})
	if err != nil {
		t.Fatal(err)
	}
	activate := httptest.NewRequest(http.MethodPost, "/managed-services/v1/service-activations", bytes.NewReader(body))
	activate.Header.Set("Authorization", "Bearer session-secret")
	activate.Header.Set("Content-Type", "application/json")
	activate.Header.Set("Idempotency-Key", "activate-postgresql")
	activateResponse := httptest.NewRecorder()
	handler.ServeHTTP(activateResponse, activate)
	if activateResponse.Code != http.StatusCreated || workflow.serviceActivateCalls != 1 ||
		authorizer.request.Action != port.AuthorizeServiceActivationActivate ||
		authorizer.request.Resource.Kind != port.ResourceServiceActivation ||
		workflow.serviceCommand.Request.Service != activation.Service ||
		workflow.serviceCommand.Authorization.TenantID != "organization-test" ||
		workflow.serviceCommand.IdempotencyKey != "activate-postgresql" {
		t.Fatalf("activation status=%d command=%#v authorization=%#v body=%s",
			activateResponse.Code, workflow.serviceCommand, authorizer.request, activateResponse.Body.String())
	}
	if location := activateResponse.Header().Get("Location"); location != "/managed-services/v1/service-activations/"+activation.Service.ID {
		t.Fatalf("activation location=%q", location)
	}

	forged := httptest.NewRequest(http.MethodPost, "/managed-services/v1/service-activations",
		strings.NewReader(string(body[:len(body)-1])+`,"accountId":"other"}`))
	forged.Header.Set("Authorization", "Bearer session-secret")
	forged.Header.Set("Content-Type", "application/json")
	forged.Header.Set("Idempotency-Key", "activate-forged")
	forgedResponse := httptest.NewRecorder()
	handler.ServeHTTP(forgedResponse, forged)
	if forgedResponse.Code != http.StatusBadRequest || workflow.serviceActivateCalls != 1 {
		t.Fatalf("forged activation status=%d calls=%d body=%s", forgedResponse.Code, workflow.serviceActivateCalls, forgedResponse.Body.String())
	}
}

func TestServiceCatalogProjectsDeniedActivationWithoutHidingReadableDefinitions(t *testing.T) {
	definitions := domain.SupportedCatalog().ListServices()
	workflow := &stubWorkflow{services: managedservicev1.ServiceDefinitionList{
		Kind: "ServiceDefinitionList", Items: definitions,
	}}
	authorizer := &stubAuthorizer{decisionFunc: func(request port.AuthorizationRequest) (port.AuthorizationDecision, error) {
		return testAuthorizationDecision(request, false), nil
	}}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/services", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var catalog managedservicev1.ServiceDefinitionList
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &catalog) != nil ||
		managedservicev1.ValidateServiceDefinitionList(catalog) != nil || len(catalog.Items) != len(definitions) ||
		catalog.ActivationCapability.Available ||
		catalog.ActivationCapability.RestrictionReason != iamv1.CapabilityAuthorityRequired {
		t.Fatalf("status=%d catalog=%#v body=%s", response.Code, catalog, response.Body.String())
	}
}

func TestCommandResultRouteDerivesAccountAndUsesClosedReadAuthority(t *testing.T) {
	completedAt := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	want := managedservicev1.CommandResultList{
		Kind: "ManagedServiceCommandResultList",
		Items: []managedservicev1.CommandResult{{
			Kind: "ManagedServiceCommandResult", IdempotencyKey: "request-quota",
			CommandType: managedservicev1.CommandQuotaActivate,
			InputDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			State:       managedservicev1.CommandSucceeded,
			Target: managedservicev1.CommandTargetReference{
				Kind: managedservicev1.CommandTargetQuotaEntitlement, ID: "quota-one",
			},
			CompletedAt: &completedAt,
		}},
	}
	workflow := &stubWorkflow{commandResults: want}
	authorizer := &stubAuthorizer{}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/command-results/QUOTA_ACTIVATE", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var got managedservicev1.CommandResultList
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(response.Body.Bytes(), &got) != nil ||
		managedservicev1.ValidateCommandResultList(got) != nil || workflow.commandResultType != managedservicev1.CommandQuotaActivate ||
		workflow.commandResultQuery.Credential != "Bearer session-secret" ||
		workflow.commandResultQuery.Authorization.TenantID != "organization-test" ||
		authorizer.request.Action != port.AuthorizeQuotaEntitlementRead ||
		authorizer.request.Resource != (port.ResourceReference{Kind: port.ResourceQuotaEntitlement, ID: "collection"}) ||
		authorizer.request.CollectionUsage != iamv1.AuthorizationCollectionList {
		t.Fatalf("status=%d result=%#v command=%q authorization=%#v body=%s",
			response.Code, got, workflow.commandResultType, authorizer.request, response.Body.String())
	}
	if workflow.commandResultCalls != 1 {
		t.Fatalf("valid command result workflow calls=%d", workflow.commandResultCalls)
	}

	invalid := httptest.NewRequest(http.MethodGet, "/managed-services/v1/command-results/ARBITRARY", nil)
	invalid.Header.Set("Authorization", "Bearer session-secret")
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest || workflow.commandResultType != managedservicev1.CommandQuotaActivate {
		t.Fatalf("invalid command status=%d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
	chunked := httptest.NewRequest(http.MethodGet, "/managed-services/v1/command-results/QUOTA_ACTIVATE", strings.NewReader("forged"))
	chunked.ContentLength = -1
	chunked.TransferEncoding = []string{"chunked"}
	chunked.Header.Set("Authorization", "Bearer session-secret")
	chunkedResponse := httptest.NewRecorder()
	handler.ServeHTTP(chunkedResponse, chunked)
	if chunkedResponse.Code != http.StatusBadRequest || workflow.commandResultCalls != 1 {
		t.Fatalf("chunked command-result body reached workflow: status=%d calls=%d body=%s",
			chunkedResponse.Code, workflow.commandResultCalls, chunkedResponse.Body.String())
	}
}

func TestServiceCatalogFailsClosedWhenCapabilityDecisionDoesNotMatchRequest(t *testing.T) {
	definitions := domain.SupportedCatalog().ListServices()
	authorizer := &stubAuthorizer{decisionFunc: func(request port.AuthorizationRequest) (port.AuthorizationDecision, error) {
		result := testAuthorizationDecision(request, true)
		result.Resource.ID = "forged-service"
		return result, nil
	}}
	handler := testHandler(t, authorizer, &stubWorkflow{services: managedservicev1.ServiceDefinitionList{
		Kind: "ServiceDefinitionList", Items: definitions,
	}})
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/services", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), definitions[0].ID) {
		t.Fatalf("mismatched capability decision leaked catalog: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestListOfferingsAuthorizesCollectionAndFiltersExactCatalogInstances(t *testing.T) {
	authorizer := &stubAuthorizer{}
	workflow := &stubWorkflow{
		offerings: managedservicev1.ServiceOfferingList{Kind: "ServiceOfferingList", Items: domain.SupportedCatalog().List()},
	}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/offerings", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if authorizer.request.Action != port.AuthorizeOfferingRead ||
		authorizer.request.Resource.Kind != port.ResourceServiceOffering ||
		authorizer.request.Credential != "Bearer session-secret" {
		t.Fatalf("authorization request=%#v", authorizer.request)
	}
	if len(authorizer.batchRequest.Requests) != len(workflow.offerings.Items) {
		t.Fatalf("batch authorization request=%#v", authorizer.batchRequest)
	}
	for index, offering := range workflow.offerings.Items {
		candidate := authorizer.batchRequest.Requests[index]
		if candidate.Resource.ID != offering.ID ||
			candidate.ResourceMode != iamv1.AuthorizationResourceInstance {
			t.Fatalf("batch authorization request=%#v", authorizer.batchRequest)
		}
	}
	var result managedservicev1.ServiceOfferingList
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Kind != "ServiceOfferingList" {
		t.Fatalf("response=%#v err=%v", result, err)
	}
}

func TestListOfferingsFiltersOnlyAllowedExactCandidates(t *testing.T) {
	offerings := domain.SupportedCatalog().List()
	second := offerings[0]
	second.ID = "mysql-8.4-enterprise"
	second.DisplayName = "MySQL 8.4 Enterprise"
	workflow := &stubWorkflow{offerings: managedservicev1.ServiceOfferingList{
		Kind: "ServiceOfferingList", Items: []managedservicev1.ServiceOffering{second, offerings[0]},
	}}
	authorizer := &stubAuthorizer{batchFunc: func(request port.AuthorizationBatchRequest) (port.AuthorizationBatch, error) {
		if len(request.Requests) != 2 || request.Requests[0].Resource.ID != offerings[0].ID ||
			request.Requests[1].Resource.ID != second.ID || request.Requests[0].RequestID == request.Requests[1].RequestID ||
			request.Requests[0].CorrelationID == "" || request.Requests[0].CorrelationID != request.Requests[1].CorrelationID {
			t.Fatalf("batch candidates were not exact, sorted and independently identified: %#v", request)
		}
		return port.AuthorizationBatch{
			TenantID: "organization-test", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
			Items: []port.AuthorizationBatchItem{
				{Resource: request.Requests[0].Resource, Allowed: true, DecisionID: "decision-allow", RequestID: request.Requests[0].RequestID},
				{Resource: request.Requests[1].Resource, Allowed: false, DecisionID: "decision-deny", RequestID: request.Requests[1].RequestID},
			},
		}, nil
	}}
	sequence := 0
	handler, err := NewHandler(authorizer, workflow, Config{NewRequestID: func() (string, error) {
		sequence++
		return fmt.Sprintf("request-list-%d", sequence), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/offerings", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result managedservicev1.ServiceOfferingList
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
		len(result.Items) != 1 || result.Items[0].ID != offerings[0].ID {
		t.Fatalf("status=%d result=%#v body=%s", response.Code, result, response.Body.String())
	}
}

func TestListOfferingsAllDeniedReturnsAnEmptyAuthorizedList(t *testing.T) {
	offerings := domain.SupportedCatalog().List()
	authorizer := &stubAuthorizer{batchFunc: func(request port.AuthorizationBatchRequest) (port.AuthorizationBatch, error) {
		items := make([]port.AuthorizationBatchItem, len(request.Requests))
		for index, item := range request.Requests {
			items[index] = port.AuthorizationBatchItem{
				Resource: item.Resource, Allowed: false,
				DecisionID: fmt.Sprintf("decision-denied-%d", index), RequestID: item.RequestID,
			}
		}
		return port.AuthorizationBatch{
			TenantID: "organization-test", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
			Items: items,
		}, nil
	}}
	handler := testHandler(t, authorizer, &stubWorkflow{offerings: managedservicev1.ServiceOfferingList{Kind: "ServiceOfferingList", Items: offerings}})
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/offerings", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result managedservicev1.ServiceOfferingList
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Items == nil || len(result.Items) != 0 {
		t.Fatalf("status=%d result=%#v body=%s", response.Code, result, response.Body.String())
	}
}

func TestListOfferingsBatchMismatchAndOutageFailClosed(t *testing.T) {
	offerings := domain.SupportedCatalog().List()
	for name, authorizer := range map[string]*stubAuthorizer{
		"identity substitution": {batchFunc: func(request port.AuthorizationBatchRequest) (port.AuthorizationBatch, error) {
			return port.AuthorizationBatch{TenantID: "organization-other", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
				Items: []port.AuthorizationBatchItem{{Resource: request.Requests[0].Resource, Allowed: true, DecisionID: "decision-one", RequestID: request.Requests[0].RequestID}}}, nil
		}},
		"resource substitution": {batchFunc: func(request port.AuthorizationBatchRequest) (port.AuthorizationBatch, error) {
			return port.AuthorizationBatch{TenantID: "organization-test", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
				Items: []port.AuthorizationBatchItem{{Resource: port.ResourceReference{Kind: port.ResourceServiceOffering, ID: "offering-other"}, Allowed: true, DecisionID: "decision-one", RequestID: request.Requests[0].RequestID}}}, nil
		}},
		"authority unavailable": {batchFunc: func(port.AuthorizationBatchRequest) (port.AuthorizationBatch, error) {
			return port.AuthorizationBatch{}, port.ErrAuthorizationUnavailable
		}},
	} {
		t.Run(name, func(t *testing.T) {
			handler := testHandler(t, authorizer, &stubWorkflow{offerings: managedservicev1.ServiceOfferingList{Kind: "ServiceOfferingList", Items: offerings}})
			request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/offerings", nil)
			request.Header.Set("Authorization", "Bearer session-secret")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), offerings[0].ID) {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestQuotaActivationRejectsUnknownPaymentFields(t *testing.T) {
	workflow := &stubWorkflow{}
	handler := testHandler(t, &stubAuthorizer{}, workflow)
	request := httptest.NewRequest(
		http.MethodPost,
		"/managed-services/v1/quota-entitlements",
		strings.NewReader(`{"offeringId":"postgresql-18","quotaShapeId":"pg-small","instanceCount":1,"price":99}`),
	)
	request.Header.Set("Authorization", "Bearer session-secret")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "quota-request")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || workflow.activateCalls != 0 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, workflow.activateCalls, response.Body.String())
	}
}

func TestCreateInstallationReturnsOnlyNormalizedPendingState(t *testing.T) {
	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	workflow := &stubWorkflow{installation: managedservicev1.ServiceInstallation{
		ID: "postgres-primary", Name: "Postgres primary", OfferingID: "postgresql-18",
		EngineVersion: "18", QuotaEntitlementID: "quota-1", RegionID: "local-primary",
		Phase: managedservicev1.InstallationPending, ResourceVersion: 1, CreatedAt: now,
		Operation: managedservicev1.InstallationOperation{
			ID: "operation-1", Kind: managedservicev1.InstallationOperationProvision,
			Phase: managedservicev1.InstallationPending, ObservedAt: now,
		},
	}}
	handler := testHandler(t, &stubAuthorizer{}, workflow)
	request := httptest.NewRequest(
		http.MethodPost,
		"/managed-services/v1/service-installations",
		strings.NewReader(`{"id":"postgres-primary","name":"Postgres primary","offeringId":"postgresql-18","quotaEntitlementId":"quota-1","regionId":"local-primary"}`),
	)
	request.Header.Set("Authorization", "Bearer session-secret")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "install-request")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || workflow.createCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, workflow.createCalls, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "password") || strings.Contains(response.Body.String(), "image") {
		t.Fatalf("native or secret field leaked: %s", response.Body.String())
	}
}

func TestTerminateInstallationAuthorizesExactResourceAndAcceptsNoSelectors(t *testing.T) {
	now := time.Date(2026, 10, 11, 8, 0, 0, 0, time.UTC)
	endpoint, credential := "127.0.0.1:25432", "credential-postgres-primary"
	workflow := &stubWorkflow{installation: managedservicev1.ServiceInstallation{
		ID: "postgres-primary", Name: "Postgres primary", OfferingID: managedservicev1.PostgreSQLOfferingID,
		EngineVersion: "18", QuotaEntitlementID: "quota-1", RegionID: "local-primary",
		Phase:    managedservicev1.InstallationTerminationPending,
		Endpoint: &endpoint, CredentialReference: &credential, ResourceVersion: 3, CreatedAt: now,
		Operation: managedservicev1.InstallationOperation{
			ID: "operation-terminate", Kind: managedservicev1.InstallationOperationTerminate,
			Phase: managedservicev1.InstallationPending, ObservedAt: now,
		},
	}}
	authorizer := &stubAuthorizer{}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(
		http.MethodPost,
		"/managed-services/v1/service-installations/postgres-primary/termination",
		nil,
	)
	request.Header.Set("Authorization", "Bearer session-secret")
	request.Header.Set("Idempotency-Key", "termination-request")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || workflow.terminateCalls != 1 ||
		authorizer.request.Action != port.AuthorizeInstallationTerminate ||
		authorizer.request.Resource != (port.ResourceReference{Kind: port.ResourceServiceInstallation, ID: "postgres-primary"}) ||
		workflow.terminateCommand.InstallationID != "postgres-primary" ||
		workflow.terminateCommand.IdempotencyKey != "termination-request" ||
		response.Header().Get("Location") != "/managed-services/v1/service-installations/postgres-primary/operation" {
		t.Fatalf("status=%d authorization=%#v command=%#v body=%s", response.Code, authorizer.request, workflow.terminateCommand, response.Body.String())
	}

	request = httptest.NewRequest(
		http.MethodPost,
		"/managed-services/v1/service-installations/postgres-primary/termination?tenantId=organization-other",
		strings.NewReader(`{"installationId":"postgres-other"}`),
	)
	request.Header.Set("Authorization", "Bearer session-secret")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "termination-forged-selector")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || workflow.terminateCalls != 1 {
		t.Fatalf("caller selector reached termination: status=%d calls=%d body=%s", response.Code, workflow.terminateCalls, response.Body.String())
	}
}

func TestGetInstallationOperationAuthorizesTheExactInstallation(t *testing.T) {
	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	authorizer := &stubAuthorizer{}
	workflow := &stubWorkflow{operation: managedservicev1.InstallationOperation{
		ID: "operation-1", Kind: managedservicev1.InstallationOperationProvision,
		Phase: managedservicev1.InstallationProvisioning, ObservedAt: now,
	}}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(
		http.MethodGet,
		"/managed-services/v1/service-installations/postgres-primary/operation",
		nil,
	)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if authorizer.request.Action != port.AuthorizeInstallationRead ||
		authorizer.request.Resource.Kind != port.ResourceServiceInstallation ||
		authorizer.request.Resource.ID != "postgres-primary" || workflow.operationReads != 1 {
		t.Fatalf("authorization=%#v operationReads=%d", authorizer.request, workflow.operationReads)
	}
	var result managedservicev1.InstallationOperation
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.ID != "operation-1" {
		t.Fatalf("response=%#v err=%v", result, err)
	}
}

func TestBindServiceRoleUsesExactInstallationAndNoAuthoritySelectors(t *testing.T) {
	now := time.Date(2026, 9, 30, 8, 0, 0, 0, time.UTC)
	template := iamv1.ServiceRoleTemplateReference{
		ID: "managedservice.installation-reader", Version: 1,
		ContentDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	authorizer := &stubAuthorizer{}
	workflow := &stubWorkflow{roleReceipt: managedservicev1.ServiceRoleBindingReceipt{
		Kind: "ServiceRoleBindingReceipt", ServiceInstallationID: "postgres-primary",
		BindingID: "binding-one", RoleID: "role-one", Template: template,
		Status: iamv1.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: now,
	}}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodPost,
		"/managed-services/v1/service-installations/postgres-primary/service-role-bindings",
		strings.NewReader(`{"template":{"id":"managedservice.installation-reader","version":1,"contentDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`))
	request.Header.Set("Authorization", "Bearer session-secret")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "bind-postgres-primary")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || workflow.bindCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, workflow.bindCalls, response.Body.String())
	}
	if authorizer.request.Action != port.AuthorizeInstallationRoleBind ||
		authorizer.request.Resource != (port.ResourceReference{Kind: port.ResourceServiceInstallation, ID: "postgres-primary"}) ||
		workflow.bindCommand.Credential != "Bearer session-secret" ||
		workflow.bindCommand.IdempotencyKey != "bind-postgres-primary" ||
		workflow.bindCommand.Request.Template != template {
		t.Fatalf("authorization=%#v command=%#v", authorizer.request, workflow.bindCommand)
	}
	for _, suffix := range []string{
		`?tenantId=forged`, `?roleId=forged`, `?purpose=PAAS`,
	} {
		attack := httptest.NewRequest(http.MethodPost,
			"/managed-services/v1/service-installations/postgres-primary/service-role-bindings"+suffix,
			strings.NewReader(`{"template":{"id":"managedservice.installation-reader","version":1,"contentDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`))
		attack.Header = request.Header.Clone()
		attackResponse := httptest.NewRecorder()
		handler.ServeHTTP(attackResponse, attack)
		if attackResponse.Code != http.StatusBadRequest {
			t.Fatalf("selector %s status=%d body=%s", suffix, attackResponse.Code, attackResponse.Body.String())
		}
	}
	selectorBody := httptest.NewRequest(http.MethodPost,
		"/managed-services/v1/service-installations/postgres-primary/service-role-bindings",
		strings.NewReader(`{"template":{"id":"managedservice.installation-reader","version":1,"contentDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"accountId":"forged"}`))
	selectorBody.Header = request.Header.Clone()
	selectorResponse := httptest.NewRecorder()
	handler.ServeHTTP(selectorResponse, selectorBody)
	if selectorResponse.Code != http.StatusBadRequest {
		t.Fatalf("body selector status=%d body=%s", selectorResponse.Code, selectorResponse.Body.String())
	}
}

func TestUnbindServiceRoleUsesExactInstallationBindingAndNoAuthoritySelectors(t *testing.T) {
	now := time.Date(2026, 9, 30, 8, 0, 0, 0, time.UTC)
	template := iamv1.ServiceRoleTemplateReference{
		ID: "managedservice.installation-reader", Version: 1,
		ContentDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	authorizer := &stubAuthorizer{}
	workflow := &stubWorkflow{roleUnbindingReceipt: managedservicev1.ServiceRoleUnbindingReceipt{
		Kind: "ServiceRoleUnbindingReceipt", ServiceInstallationID: "postgres-primary",
		BindingID: "binding-one", RoleID: "role-one", Template: template,
		Status: iamv1.WorkloadRoleBindingRevoked, ResourceVersion: 2,
		CreatedAt: now, RevokedAt: now.Add(time.Second),
	}}
	handler := testHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodDelete,
		"/managed-services/v1/service-installations/postgres-primary/service-role-bindings/binding-one",
		strings.NewReader(`{"resourceVersion":1}`))
	request.Header.Set("Authorization", "Bearer session-secret")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "unbind-postgres-primary")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || workflow.unbindCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, workflow.unbindCalls, response.Body.String())
	}
	if authorizer.request.Action != port.AuthorizeInstallationRoleUnbind ||
		authorizer.request.Resource != (port.ResourceReference{Kind: port.ResourceServiceInstallation, ID: "postgres-primary"}) ||
		workflow.unbindCommand.Credential != "Bearer session-secret" ||
		workflow.unbindCommand.InstallationID != "postgres-primary" || workflow.unbindCommand.BindingID != "binding-one" ||
		workflow.unbindCommand.IdempotencyKey != "unbind-postgres-primary" || workflow.unbindCommand.Request.ResourceVersion != 1 {
		t.Fatalf("authorization=%#v command=%#v", authorizer.request, workflow.unbindCommand)
	}
	for _, suffix := range []string{`?tenantId=forged`, `?roleId=forged`, `?purpose=PAAS`} {
		attack := httptest.NewRequest(http.MethodDelete,
			"/managed-services/v1/service-installations/postgres-primary/service-role-bindings/binding-one"+suffix,
			strings.NewReader(`{"resourceVersion":1}`))
		attack.Header = request.Header.Clone()
		attackResponse := httptest.NewRecorder()
		handler.ServeHTTP(attackResponse, attack)
		if attackResponse.Code != http.StatusBadRequest {
			t.Fatalf("selector %s status=%d body=%s", suffix, attackResponse.Code, attackResponse.Body.String())
		}
	}
	selectorBody := httptest.NewRequest(http.MethodDelete,
		"/managed-services/v1/service-installations/postgres-primary/service-role-bindings/binding-one",
		strings.NewReader(`{"resourceVersion":1,"accountId":"forged"}`))
	selectorBody.Header = request.Header.Clone()
	selectorResponse := httptest.NewRecorder()
	handler.ServeHTTP(selectorResponse, selectorBody)
	if selectorResponse.Code != http.StatusBadRequest {
		t.Fatalf("body selector status=%d body=%s", selectorResponse.Code, selectorResponse.Body.String())
	}
}

func TestResourceReadRejectsMalformedIdentityBeforeWorkflow(t *testing.T) {
	workflow := &stubWorkflow{}
	handler := testHandler(t, &stubAuthorizer{}, workflow)
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/offerings/%20", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || workflow.offeringReads != 0 {
		t.Fatalf("status=%d reads=%d body=%s", response.Code, workflow.offeringReads, response.Body.String())
	}
}

func TestAuthorizationDenialFailsClosed(t *testing.T) {
	handler := testHandler(t, &stubAuthorizer{err: port.ErrPermissionDenied}, &stubWorkflow{})
	request := httptest.NewRequest(http.MethodGet, "/managed-services/v1/regions", nil)
	request.Header.Set("Authorization", "Bearer session-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func testHandler(t *testing.T, authorizer port.Authorizer, workflow Workflow) http.Handler {
	t.Helper()
	sequence := 0
	handler, err := NewHandler(authorizer, workflow, Config{
		NewRequestID: func() (string, error) {
			sequence++
			if sequence == 1 {
				return "request-test", nil
			}
			return fmt.Sprintf("request-test-%d", sequence), nil
		},
	})
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	return handler
}

type stubAuthorizer struct {
	request         port.AuthorizationRequest
	decisionRequest port.AuthorizationRequest
	decision        *port.AuthorizationDecision
	decisionFunc    func(port.AuthorizationRequest) (port.AuthorizationDecision, error)
	batchRequest    port.AuthorizationBatchRequest
	batch           *port.AuthorizationBatch
	batchFunc       func(port.AuthorizationBatchRequest) (port.AuthorizationBatch, error)
	err             error
}

func (authorizer *stubAuthorizer) AuthorizeBatch(
	_ context.Context,
	request port.AuthorizationBatchRequest,
) (port.AuthorizationBatch, error) {
	authorizer.batchRequest = request
	if authorizer.err != nil {
		return port.AuthorizationBatch{}, authorizer.err
	}
	if authorizer.batchFunc != nil {
		return authorizer.batchFunc(request)
	}
	if authorizer.batch != nil {
		return *authorizer.batch, nil
	}
	result := port.AuthorizationBatch{
		TenantID: "organization-test", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
		Items: make([]port.AuthorizationBatchItem, len(request.Requests)),
	}
	for index, item := range request.Requests {
		result.Items[index] = port.AuthorizationBatchItem{
			Resource: item.Resource, Allowed: true,
			DecisionID: fmt.Sprintf("decision-batch-%d", index+1), RequestID: item.RequestID,
		}
	}
	return result, nil
}

func (authorizer *stubAuthorizer) Authorize(
	_ context.Context,
	request port.AuthorizationRequest,
) (port.Authorization, error) {
	authorizer.request = request
	if authorizer.err != nil {
		return port.Authorization{}, authorizer.err
	}
	return port.Authorization{
		TenantID: "organization-test", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
		DecisionID: "decision-test", RequestID: request.RequestID,
	}, nil
}

func (authorizer *stubAuthorizer) Decide(
	_ context.Context,
	request port.AuthorizationRequest,
) (port.AuthorizationDecision, error) {
	authorizer.decisionRequest = request
	if authorizer.err != nil {
		return port.AuthorizationDecision{}, authorizer.err
	}
	if authorizer.decisionFunc != nil {
		return authorizer.decisionFunc(request)
	}
	if authorizer.decision != nil {
		return *authorizer.decision, nil
	}
	return testAuthorizationDecision(request, true), nil
}

func testAuthorizationDecision(request port.AuthorizationRequest, allowed bool) port.AuthorizationDecision {
	result := port.AuthorizationDecision{
		Allowed: allowed, DecisionID: "decision-capability", Action: request.Action,
		Resource: request.Resource, ResourceMode: request.ResourceMode,
		CollectionUsage: request.CollectionUsage, RequestID: request.RequestID,
	}
	if allowed {
		result.TenantID = "organization-test"
		result.Subject = &paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"}
	}
	return result
}

type stubWorkflow struct {
	services             managedservicev1.ServiceDefinitionList
	activation           managedservicev1.ServiceActivation
	serviceReads         int
	activationReads      int
	serviceActivateCalls int
	serviceCommand       usecase.ActivateServiceCommand
	offerings            managedservicev1.ServiceOfferingList
	installation         managedservicev1.ServiceInstallation
	operation            managedservicev1.InstallationOperation
	offeringReads        int
	operationReads       int
	activateCalls        int
	createCalls          int
	terminateCalls       int
	terminateCommand     usecase.TerminateInstallationCommand
	bindCalls            int
	bindCommand          usecase.BindServiceRoleCommand
	roleReceipt          managedservicev1.ServiceRoleBindingReceipt
	unbindCalls          int
	unbindCommand        usecase.UnbindServiceRoleCommand
	roleUnbindingReceipt managedservicev1.ServiceRoleUnbindingReceipt
	commandResults       managedservicev1.CommandResultList
	commandResultCalls   int
	commandResultType    managedservicev1.CommandType
	commandResultQuery   usecase.ListCommandResultsQuery
}

func (workflow *stubWorkflow) ListServices(context.Context, port.Authorization) (managedservicev1.ServiceDefinitionList, error) {
	return workflow.services, nil
}

func (workflow *stubWorkflow) GetService(context.Context, port.Authorization, string) (managedservicev1.ServiceDefinition, error) {
	workflow.serviceReads++
	if len(workflow.services.Items) == 0 {
		return managedservicev1.ServiceDefinition{}, usecase.ErrNotFound
	}
	return workflow.services.Items[0], nil
}

func (workflow *stubWorkflow) ListServiceActivations(context.Context, port.Authorization) (managedservicev1.ServiceActivationList, error) {
	items := []managedservicev1.ServiceActivation{}
	if workflow.activation.Service.ID != "" {
		items = append(items, workflow.activation)
	}
	return managedservicev1.ServiceActivationList{Kind: "ServiceActivationList", Items: items}, nil
}

func (workflow *stubWorkflow) GetServiceActivation(context.Context, port.Authorization, string) (managedservicev1.ServiceActivation, error) {
	workflow.activationReads++
	if workflow.activation.Service.ID == "" {
		return managedservicev1.ServiceActivation{}, usecase.ErrNotFound
	}
	return workflow.activation, nil
}

func (workflow *stubWorkflow) ActivateService(
	_ context.Context,
	command usecase.ActivateServiceCommand,
) (managedservicev1.ServiceActivation, bool, error) {
	workflow.serviceActivateCalls++
	workflow.serviceCommand = command
	return workflow.activation, false, nil
}

func (workflow *stubWorkflow) ListOfferings(context.Context, port.Authorization) (managedservicev1.ServiceOfferingList, error) {
	return workflow.offerings, nil
}

func (workflow *stubWorkflow) GetOffering(context.Context, port.Authorization, string) (managedservicev1.ServiceOffering, error) {
	workflow.offeringReads++
	if len(workflow.offerings.Items) == 0 {
		return managedservicev1.ServiceOffering{}, usecase.ErrNotFound
	}
	return workflow.offerings.Items[0], nil
}

func (workflow *stubWorkflow) ListRegions(context.Context, port.Authorization) (managedservicev1.RegionList, error) {
	return managedservicev1.RegionList{Kind: "RegionList", Items: []managedservicev1.Region{}}, nil
}

func (workflow *stubWorkflow) GetRegion(context.Context, port.Authorization, string) (managedservicev1.Region, error) {
	return managedservicev1.Region{}, usecase.ErrNotFound
}

func (workflow *stubWorkflow) ListQuotaEntitlements(context.Context, port.Authorization) (managedservicev1.QuotaEntitlementList, error) {
	return managedservicev1.QuotaEntitlementList{Kind: "QuotaEntitlementList", Items: []managedservicev1.QuotaEntitlement{}}, nil
}

func (workflow *stubWorkflow) GetQuotaEntitlement(context.Context, port.Authorization, string) (managedservicev1.QuotaEntitlement, error) {
	return managedservicev1.QuotaEntitlement{}, usecase.ErrNotFound
}

func (workflow *stubWorkflow) ListServiceInstallations(context.Context, port.Authorization) (managedservicev1.ServiceInstallationList, error) {
	return managedservicev1.ServiceInstallationList{Kind: "ServiceInstallationList", Items: []managedservicev1.ServiceInstallation{}}, nil
}

func (workflow *stubWorkflow) GetServiceInstallation(context.Context, port.Authorization, string) (managedservicev1.ServiceInstallation, error) {
	return workflow.installation, nil
}

func (workflow *stubWorkflow) GetInstallationOperation(context.Context, port.Authorization, string) (managedservicev1.InstallationOperation, error) {
	workflow.operationReads++
	return workflow.operation, nil
}

func (workflow *stubWorkflow) ListCommandResults(
	_ context.Context,
	query usecase.ListCommandResultsQuery,
) (managedservicev1.CommandResultList, error) {
	workflow.commandResultCalls++
	workflow.commandResultType, workflow.commandResultQuery = query.CommandType, query
	return workflow.commandResults, nil
}

func (workflow *stubWorkflow) ActivateQuota(
	context.Context,
	usecase.ActivateQuotaCommand,
) (managedservicev1.QuotaEntitlement, bool, error) {
	workflow.activateCalls++
	return managedservicev1.QuotaEntitlement{}, false, errors.New("not configured")
}

func (workflow *stubWorkflow) CreateInstallation(
	context.Context,
	usecase.CreateInstallationCommand,
) (managedservicev1.ServiceInstallation, bool, error) {
	workflow.createCalls++
	return workflow.installation, false, nil
}

func (workflow *stubWorkflow) TerminateInstallation(
	_ context.Context,
	command usecase.TerminateInstallationCommand,
) (managedservicev1.ServiceInstallation, bool, error) {
	workflow.terminateCalls++
	workflow.terminateCommand = command
	return workflow.installation, false, nil
}

func (workflow *stubWorkflow) BindServiceRole(
	_ context.Context,
	command usecase.BindServiceRoleCommand,
) (managedservicev1.ServiceRoleBindingReceipt, error) {
	workflow.bindCalls++
	workflow.bindCommand = command
	return workflow.roleReceipt, nil
}

func (workflow *stubWorkflow) UnbindServiceRole(
	_ context.Context,
	command usecase.UnbindServiceRoleCommand,
) (managedservicev1.ServiceRoleUnbindingReceipt, error) {
	workflow.unbindCalls++
	workflow.unbindCommand = command
	return workflow.roleUnbindingReceipt, nil
}

func TestEmptyReleaseCatalogStillAuthorizesTheCollectionAndActivation(t *testing.T) {
	for _, resource := range []string{"services", "offerings"} {
		workflow := &stubWorkflow{
			services:  managedservicev1.ServiceDefinitionList{Kind: "ServiceDefinitionList", Items: []managedservicev1.ServiceDefinition{}},
			offerings: managedservicev1.ServiceOfferingList{Kind: "ServiceOfferingList", Items: []managedservicev1.ServiceOffering{}},
		}
		auth := &stubAuthorizer{batchFunc: func(port.AuthorizationBatchRequest) (port.AuthorizationBatch, error) {
			t.Fatal("empty selection issued a resource authorization batch")
			return port.AuthorizationBatch{}, nil
		}}
		handler := testHandler(t, auth, workflow)
		req := httptest.NewRequest(http.MethodGet, "/managed-services/v1/"+resource, nil)
		req.Header.Set("Authorization", "Bearer session-secret")
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK || auth.request.Resource.ID != "collection" || !strings.Contains(resp.Body.String(), `"items":[]`) {
			t.Fatalf("%s returned %d %s", resource, resp.Code, resp.Body)
		}
		if resource == "services" {
			var result managedservicev1.ServiceDefinitionList
			if json.Unmarshal(resp.Body.Bytes(), &result) != nil || managedservicev1.ValidateServiceDefinitionList(result) != nil ||
				auth.decisionRequest.Action != port.AuthorizeServiceActivationActivate {
				t.Fatal("empty catalog bypassed activation capability")
			}
		}
	}
}
