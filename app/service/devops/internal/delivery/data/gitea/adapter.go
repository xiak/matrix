// Package gitea implements the pinned Gitea 1.27.3 source protocols.
package gitea

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcehttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceingress"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

const (
	AdapterID = sourcev1.GiteaAdapterID
)

type Adapter struct{}

var _ sourceingress.ProviderAdapter = (*Adapter)(nil)

func NewAdapter() *Adapter {
	return &Adapter{}
}

func (*Adapter) ID() devopsv1.ResourceID {
	return AdapterID
}

func (*Adapter) AuthenticateAndNormalize(
	ctx context.Context,
	request sourceingress.ProviderRequest,
) (sourceingress.ProviderChange, error) {
	if ctx == nil {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return sourceingress.ProviderChange{}, err
	}
	if len(request.Body) == 0 || len(request.Body) > sourceingress.MaximumWebhookBodyBytes {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	signature, validSignature := decodeSignature(request.Headers[sourcev1.GiteaSignature])
	if !validSignature || !request.SecretSet.Matches(func(secret []byte) bool {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(request.Body)
		expected := mac.Sum(nil)
		matched := subtle.ConstantTimeCompare(expected, signature) == 1
		clear(expected)
		return matched
	}) {
		clear(signature)
		return sourceingress.ProviderChange{}, sourceingress.ErrUnauthenticated
	}
	clear(signature)

	if devopsv1.ValidateSourceConnection(request.Connection) != nil ||
		request.Connection.Spec.AdapterID != AdapterID {
		return sourceingress.ProviderChange{}, sourceingress.ErrPrecondition
	}
	event := request.Headers[sourcev1.GiteaEvent]
	deliveryID := request.Headers[sourcev1.GiteaDelivery]
	if event != "pull_request" && event != "push" {
		return sourceingress.ProviderChange{}, sourceingress.ErrUnsupportedEvent
	}
	if _, err := devopsv1.SourceEventID(
		request.Connection.Metadata.Scope,
		request.Connection.Metadata.ID,
		deliveryID,
	); err != nil {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	if sourcehttp.RejectAmbiguousJSON(request.Body) != nil {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	change, err := interpretEvent(event, request.Connection.Spec.EndpointOrigin, request.Body)
	if err != nil {
		return sourceingress.ProviderChange{}, err
	}
	change.DeliveryID = deliveryID
	return change, nil
}

func interpretEvent(event, origin string, body []byte) (sourceingress.ProviderChange, error) {
	if event == "push" {
		var push struct {
			Ref        string         `json:"ref"`
			Before     string         `json:"before"`
			After      string         `json:"after"`
			Repository hookRepository `json:"repository"`
			Head       struct {
				ID string `json:"id"`
			} `json:"head_commit"`
		}
		if json.Unmarshal(body, &push) != nil || push.Ref != "refs/heads/"+push.Repository.DefaultBranch || push.Head.ID != push.After {
			return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
		}
		return mainlineSignal(origin, push.Repository, domain.MainlineSignal{Branch: push.Repository.DefaultBranch, Commit: push.After, Base: push.Before})
	}
	var payload pullRequestPayload
	if json.Unmarshal(body, &payload) != nil {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	return normalizePayload(payload, origin)
}

type pullRequestPayload struct {
	Action      string          `json:"action"`
	Number      int64           `json:"number"`
	PullRequest *pullRequest    `json:"pull_request"`
	Repository  *hookRepository `json:"repository"`
}

type pullRequest struct {
	Merged      bool       `json:"merged"`
	MergeCommit string     `json:"merge_commit_sha"`
	Number      int64      `json:"number"`
	Base        hookBranch `json:"base"`
	Head        hookBranch `json:"head"`
}

type hookBranch struct {
	Ref    string          `json:"ref"`
	SHA    string          `json:"sha"`
	RepoID int64           `json:"repo_id"`
	Repo   *hookRepository `json:"repo"`
}

type hookRepository struct {
	DefaultBranch    string `json:"default_branch"`
	ID               int64  `json:"id"`
	FullName         string `json:"full_name"`
	URL              string `json:"url"`
	HTMLURL          string `json:"html_url"`
	CloneURL         string `json:"clone_url"`
	ObjectFormatName string `json:"object_format_name"`
}

func normalizePayload(
	payload pullRequestPayload,
	endpointOrigin string,
) (sourceingress.ProviderChange, error) {
	if payload.PullRequest == nil || payload.Repository == nil ||
		payload.Number < 1 || uint64(payload.Number) > devopsv1.MaximumContractInteger ||
		payload.PullRequest.Number != payload.Number ||
		payload.Repository.ID < 1 || uint64(payload.Repository.ID) > devopsv1.MaximumContractInteger ||
		payload.PullRequest.Base.RepoID != payload.Repository.ID ||
		payload.PullRequest.Base.Repo == nil ||
		!sameRepository(*payload.Repository, *payload.PullRequest.Base.Repo) ||
		!repositoryUsesEndpointOrigin(*payload.Repository, endpointOrigin) ||
		!repositoryUsesEndpointOrigin(*payload.PullRequest.Base.Repo, endpointOrigin) {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	if pr := payload.PullRequest; payload.Action == "closed" && pr.Merged {
		if pr.Head.RepoID != payload.Repository.ID || pr.Base.Ref != payload.Repository.DefaultBranch {
			return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
		}
		return mainlineSignal(endpointOrigin, *payload.Repository, domain.MainlineSignal{Branch: pr.Base.Ref, Commit: pr.MergeCommit, Number: uint64(pr.Number), Head: pr.Head.SHA})
	}
	action, found := mapAction(payload.Action)
	if !found {
		return sourceingress.ProviderChange{}, sourceingress.ErrUnsupportedEvent
	}
	change := devopsv1.ChangeIdentity{
		Number:            uint64(payload.Number),
		Action:            action,
		HeadCommit:        payload.PullRequest.Head.SHA,
		TrustedBaseCommit: payload.PullRequest.Base.SHA,
	}
	if devopsv1.ValidateTrustedDefaultBranch(payload.PullRequest.Base.Ref) != nil ||
		devopsv1.ValidateChangeIdentity(change) != nil ||
		!objectFormatMatches(payload.Repository.ObjectFormatName, change.HeadCommit) ||
		!objectFormatMatches(payload.Repository.ObjectFormatName, change.TrustedBaseCommit) {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	return sourceingress.ProviderChange{
		ExternalRepositoryID: devopsv1.ResourceID(strconv.FormatInt(payload.Repository.ID, 10)),
		TrustedBaseBranch:    payload.PullRequest.Base.Ref,
		Change:               change,
	}, nil
}

func mainlineSignal(origin string, repo hookRepository, signal domain.MainlineSignal) (sourceingress.ProviderChange, error) {
	if _, managed := sourcetrust.PublicOrigin(origin); !managed || signal.Validate() != nil ||
		repo.ID < 1 || uint64(repo.ID) > devopsv1.MaximumContractInteger || repo.FullName == "" || repo.ObjectFormatName != "sha1" ||
		!repositoryUsesEndpointOrigin(repo, origin) {
		return sourceingress.ProviderChange{}, sourceingress.ErrInvalidArgument
	}
	return sourceingress.ProviderChange{ExternalRepositoryID: devopsv1.ResourceID(strconv.FormatInt(repo.ID, 10)), Mainline: &signal}, nil
}

func mapAction(value string) (devopsv1.ChangeAction, bool) {
	switch value {
	case "opened":
		return devopsv1.ChangeOpened, true
	case "reopened":
		return devopsv1.ChangeReopened, true
	case "synchronized":
		return devopsv1.ChangeUpdated, true
	default:
		return "", false
	}
}

func sameRepository(left, right hookRepository) bool {
	return left.ID == right.ID && left.FullName != "" && left.FullName == right.FullName &&
		left.URL == right.URL && left.HTMLURL == right.HTMLURL &&
		left.CloneURL == right.CloneURL && left.ObjectFormatName == right.ObjectFormatName
}

func repositoryUsesEndpointOrigin(repository hookRepository, endpointOrigin string) bool {
	endpointOrigin, _ = sourcetrust.PublicOrigin(endpointOrigin)
	if endpointOrigin == "" {
		return false
	}
	for _, raw := range []string{repository.URL, repository.HTMLURL, repository.CloneURL} {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
			parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
			return false
		}
		if parsed.Scheme+"://"+parsed.Host != endpointOrigin {
			return false
		}
	}
	return true
}

func objectFormatMatches(format, objectID string) bool {
	return format == "sha1" && len(objectID) == 40
}

func decodeSignature(value string) ([]byte, bool) {
	if len(value) != sha256.Size*2 {
		return nil, false
	}
	for _, character := range value {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return nil, false
		}
	}
	decoded, err := hex.DecodeString(value)
	return decoded, err == nil
}
