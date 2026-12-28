// Package iamhttp adapts delivery authorization to the independently deployed
// Matrix IAM public API.
package iamhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/internal/authorityhttp"
)

var _ port.Authorizer = (*Client)(nil)

type Config struct {
	Endpoint          string
	ServiceCredential iamv1.Secret
	HTTPClient        *http.Client
}

type Client struct {
	http              *authorityhttp.Client
	serviceCredential iamv1.Secret
	profileRequest    []byte
	observers         observerSessions
}

func NewClient(config Config) (*Client, error) {
	httpClient, err := authorityhttp.New(config.Endpoint, config.HTTPClient)
	if err != nil {
		return nil, errors.New("IAM endpoint is invalid")
	}
	if !config.ServiceCredential.Present() {
		return nil, errors.New("DevOps service credential is required")
	}
	// Pin the product's compiled contract. The result of a probe must
	// never override it or act as a permission to access a tenant.
	profile, ok := iamv1.LookupAuthorizationProfile(iamv1.ProductDevOps)
	if !ok || profile.CallingService != iamv1.ServiceDevOps {
		return nil, port.ErrAuthorizationUnavailable
	}
	_, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
	if err != nil {
		return nil, port.ErrAuthorizationUnavailable
	}
	ref, err := json.Marshal(iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest})
	if err != nil {
		return nil, port.ErrAuthorizationUnavailable
	}
	return &Client{http: httpClient, serviceCredential: config.ServiceCredential, profileRequest: ref}, nil
}

func (client *Client) Ready(ctx context.Context) error {
	if client == nil || client.http == nil || ctx == nil {
		return port.ErrAuthorizationUnavailable
	}
	response, err := client.http.Do(
		ctx, http.MethodPost, "/v1/internal/service-identity:verify-profile", bytes.NewReader(client.profileRequest), "application/json",
		client.serviceCredential, iamv1.Secret{},
	)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	defer response.Body.Close()
	var identity iamv1.ServiceIdentity
	if response.StatusCode != http.StatusOK ||
		!authorityhttp.ResponseIsJSON(response) ||
		iamv1.DecodeRequest(response.Body, &identity) != nil ||
		iamv1.ValidateServiceIdentity(identity) != nil ||
		identity.Purpose != iamv1.ServiceDevOps {
		return port.ErrAuthorizationUnavailable
	}
	return nil
}

func (client *Client) Authorize(
	ctx context.Context,
	request port.AuthorizationRequest,
) (port.Authorization, error) {
	if client == nil || client.http == nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	if ctx == nil || port.ValidateAuthorizationRequest(request) != nil {
		return port.Authorization{}, port.ErrUnauthenticated
	}
	subjectCredential, err := parseBearer(request.Credential)
	if err != nil {
		return port.Authorization{}, port.ErrUnauthenticated
	}
	mode, usage := iamv1.AuthorizationResourceInstance, iamv1.AuthorizationCollectionUsage("")
	if request.List {
		mode, usage = iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionList
	}
	iamRequest, err := iamv1.NewAuthorizationRequest(
		request.Action,
		request.Resource,
		mode, usage,
		request.RequestID,
		request.CorrelationID,
	)
	if err != nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	decision, err := client.decide(ctx, subjectCredential, iamRequest)
	if err != nil {
		return port.Authorization{}, err
	}
	return authorizationFromDecision(request, decision)
}

func (client *Client) decide(ctx context.Context, subjectCredential iamv1.Secret, iamRequest iamv1.AuthorizationRequest) (iamv1.AuthorizationDecision, error) {
	body, err := json.Marshal(iamRequest)
	if err != nil {
		return iamv1.AuthorizationDecision{}, port.ErrAuthorizationUnavailable
	}
	defer clear(body)
	response, err := client.http.Do(
		ctx, http.MethodPost, "/v1/authorize", bytes.NewReader(body), "application/json",
		client.serviceCredential, subjectCredential,
	)
	if err != nil {
		return iamv1.AuthorizationDecision{}, port.ErrAuthorizationUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return iamv1.AuthorizationDecision{}, authorizationStatusError(response.StatusCode)
	}
	var decision iamv1.AuthorizationDecision
	if !authorityhttp.ResponseIsJSON(response) ||
		iamv1.DecodeRequest(response.Body, &decision) != nil ||
		iamv1.ValidateAuthorizationDecision(decision) != nil ||
		iamv1.CheckAuthorizationDecisionForRequest(decision, iamRequest) != nil {
		return iamv1.AuthorizationDecision{}, port.ErrAuthorizationUnavailable
	}
	return decision, nil
}

func (client *Client) VerifyProjectReview(ctx context.Context, credential string, q iamv1.VerifyProjectReviewRequest) (iamv1.ProjectReview, error) {
	var result iamv1.ProjectReview
	if iamv1.ValidateVerifyProjectReviewRequest(q) != nil {
		return result, port.ErrAuthorizationUnavailable
	}
	err := client.projectReceipt(ctx, credential, "/v1/internal/project-reviews:verify", q, &result)
	if err != nil {
		return iamv1.ProjectReview{}, err
	}
	return result, nil
}

func (client *Client) ResolveProjectActors(ctx context.Context, credential string, q iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
	var result iamv1.ProjectActors
	if iamv1.ValidateResolveProjectActorsRequest(q) != nil {
		return result, port.ErrUnauthenticated
	}
	err := client.projectReceipt(ctx, credential, "/v1/internal/project-actors:resolve", q, &result)
	if err != nil {
		return iamv1.ProjectActors{}, err
	}
	return result, nil
}

func (client *Client) projectReceipt(ctx context.Context, credential, path string, q, result any) error {
	subject, err := parseBearer(credential)
	if err != nil {
		return port.ErrUnauthenticated
	}
	body, err := json.Marshal(q)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	defer clear(body)
	response, err := client.http.Do(ctx, http.MethodPost, path, bytes.NewReader(body), "application/json", client.serviceCredential, subject)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return authorizationStatusError(response.StatusCode)
	}
	if !authorityhttp.ResponseIsJSON(response) || iamv1.DecodeRequest(response.Body, result) != nil {
		return port.ErrAuthorizationUnavailable
	}
	return nil
}

func authorizationFromDecision(
	request port.AuthorizationRequest,
	decision iamv1.AuthorizationDecision,
) (port.Authorization, error) {
	if !decision.Allowed {
		return port.Authorization{}, port.ErrActionDenied
	}
	if decision.Subject == nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	subjectKind, err := toDevOpsSubjectKind(decision.Subject.Type)
	if err != nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	authorization := port.Authorization{List: request.List,
		TenantID:   devopsv1.TenantID(decision.TenantID),
		Subject:    devopsv1.SubjectRef{Kind: subjectKind, ID: string(decision.Subject.ID)},
		DecisionID: string(decision.ID), Action: decision.Action, Resource: decision.Resource,
		RequestID: decision.RequestID, CorrelationID: request.CorrelationID, TraceParent: request.TraceParent,
	}
	if port.ValidateDecision(authorization, request) != nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	return authorization, nil
}

func parseBearer(value string) (iamv1.Secret, error) {
	const prefix = "Bearer "
	if !strings.HasPrefix(value, prefix) || len(value) == len(prefix) ||
		strings.Contains(value[len(prefix):], " ") {
		return iamv1.Secret{}, errors.New("authorization credential is invalid")
	}
	return iamv1.NewSecret(value[len(prefix):])
}

func toDevOpsSubjectKind(value iamv1.SubjectType) (devopsv1.SubjectKind, error) {
	switch value {
	case iamv1.SubjectUser:
		return devopsv1.SubjectUser, nil
	case iamv1.SubjectServiceAccount:
		return devopsv1.SubjectServiceAccount, nil
	default:
		return "", errors.New("IAM subject type cannot map to DevOps")
	}
}

func authorizationStatusError(status int) error {
	switch status {
	case http.StatusUnauthorized:
		return port.ErrUnauthenticated
	case http.StatusForbidden:
		return port.ErrPermissionDenied
	default:
		return port.ErrAuthorizationUnavailable
	}
}
