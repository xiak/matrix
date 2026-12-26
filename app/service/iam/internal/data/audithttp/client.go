package audithttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/auditdispatch"
	"github.com/xiak/matrix/app/service/internal/authorityhttp"
)

var _ auditdispatch.AuditIngestor = (*Client)(nil)

type Config struct {
	Endpoint   string
	Credential iamv1.Secret
	HTTPClient *http.Client
}

type Client struct {
	http       *authorityhttp.Client
	credential iamv1.Secret
}

func NewClient(config Config) (*Client, error) {
	httpClient, err := authorityhttp.New(config.Endpoint, config.HTTPClient)
	if err != nil {
		return nil, errors.New("Audit endpoint is invalid")
	}
	if !config.Credential.Present() {
		return nil, errors.New("IAM Audit producer credential is required")
	}
	return &Client{http: httpClient, credential: config.Credential}, nil
}

func (client *Client) Ready(ctx context.Context) error {
	if client == nil || client.http == nil || ctx == nil {
		return auditdispatch.ErrIngestUnavailable
	}
	response, err := client.http.Do(
		ctx,
		http.MethodGet,
		"/ready",
		nil,
		"",
		client.credential,
		iamv1.Secret{},
	)
	if err != nil {
		return auditdispatch.ErrIngestUnavailable
	}
	defer response.Body.Close()
	var readiness auditv1.Readiness
	if response.StatusCode != http.StatusOK || !authorityhttp.ResponseIsJSON(response) ||
		auditv1.DecodeRequest(response.Body, &readiness) != nil ||
		auditv1.ValidateReadiness(readiness) != nil ||
		readiness.State != auditv1.ReadinessReady {
		return auditdispatch.ErrIngestUnavailable
	}
	return nil
}

func (client *Client) Ingest(ctx context.Context, event auditv1.Event) error {
	if client == nil || client.http == nil {
		return auditdispatch.ErrIngestUnavailable
	}
	if ctx == nil || auditv1.ValidateEventForSource(auditv1.SourceIAM, event) != nil {
		return auditdispatch.ErrIngestInvalid
	}
	response, err := client.post(ctx, "/v1/events", event)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	expectedOutcome := auditv1.IngestionOutcome("")
	switch response.StatusCode {
	case http.StatusCreated:
		expectedOutcome = auditv1.IngestionAccepted
	case http.StatusOK:
		expectedOutcome = auditv1.IngestionDuplicate
	default:
		return statusError(response.StatusCode)
	}
	var result auditv1.IngestionResult
	if !authorityhttp.ResponseIsJSON(response) || auditv1.DecodeRequest(response.Body, &result) != nil ||
		auditv1.ValidateIngestionResult(result) != nil || result.Outcome != expectedOutcome ||
		result.Record.Source != auditv1.SourceIAM || !result.Record.Event.Equal(event) {
		return auditdispatch.ErrIngestUnavailable
	}
	return nil
}

func (client *Client) IngestBatch(ctx context.Context, batch auditv1.IngestBatchRequest) error {
	if client == nil || client.http == nil {
		return auditdispatch.ErrIngestUnavailable
	}
	if ctx == nil || auditv1.ValidateIngestBatchRequest(batch) != nil {
		return auditdispatch.ErrIngestInvalid
	}
	response, err := client.post(ctx, "/v1/events:ingestBatch", batch)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return statusError(response.StatusCode)
	}
	var result auditv1.IngestBatchResult
	if !authorityhttp.ResponseIsJSON(response) || auditv1.DecodeRequest(response.Body, &result) != nil ||
		auditv1.ValidateIngestBatchResult(result, batch) != nil {
		return auditdispatch.ErrIngestUnavailable
	}
	return nil
}

func (client *Client) post(ctx context.Context, path string, value any) (*http.Response, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, auditdispatch.ErrIngestInvalid
	}
	defer clear(body)
	response, err := client.http.Do(
		ctx,
		http.MethodPost,
		path,
		bytes.NewReader(body),
		"application/json",
		client.credential,
		iamv1.Secret{},
	)
	if err != nil {
		return nil, fmt.Errorf("call Audit authority: %w", auditdispatch.ErrIngestUnavailable)
	}
	return response, nil

}

func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return auditdispatch.ErrIngestUnauthenticated
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge,
		http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return auditdispatch.ErrIngestInvalid
	case http.StatusConflict:
		return auditdispatch.ErrIngestConflict
	default:
		return auditdispatch.ErrIngestUnavailable
	}
}
