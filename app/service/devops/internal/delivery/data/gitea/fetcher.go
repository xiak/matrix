package gitea

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcegit"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

type Fetcher struct {
	credentials CredentialResolver
	trust       TrustResolver
	client      *http.Client
}

func (*Fetcher) ID() devopsv1.ResourceID { return AdapterID }

var _ sourceacquisition.SourceFetcher = (*Fetcher)(nil)

func NewFetcher(credentials CredentialResolver, trust TrustResolver) (*Fetcher, error) {
	if credentials == nil || trust == nil {
		return nil, errors.New("Gitea source fetch credential and trust resolvers are required")
	}
	fetcher, err := newFetcher(credentials, sourcegit.NewClient(nil))
	if err != nil {
		return nil, err
	}
	fetcher.trust = trust
	return fetcher, nil
}

func newFetcher(credentials CredentialResolver, httpClient *http.Client) (*Fetcher, error) {
	if credentials == nil || httpClient == nil || httpClient.Transport == nil ||
		httpClient.Timeout != sourceacquisition.AcquisitionDeadline || httpClient.CheckRedirect == nil {
		return nil, errors.New("Gitea source fetcher configuration is invalid")
	}
	return &Fetcher{credentials: credentials, client: httpClient}, nil
}

func (fetcher *Fetcher) Fetch(
	ctx context.Context,
	command sourceacquisition.Command,
	destination io.Writer,
) (sourceacquisition.ArchiveContent, error) {
	if fetcher == nil || fetcher.credentials == nil || fetcher.client == nil ||
		ctx == nil || destination == nil || sourceacquisition.ValidateCommand(command) != nil ||
		command.Connection.Spec.AdapterID != AdapterID ||
		command.Lease.Mode != runlifecycle.ClaimExecute {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return sourceacquisition.ArchiveContent{}, err
	}
	headCommit := command.Lease.Run.Input.Change.HeadCommit
	baseCommit := command.Lease.Run.Input.Change.TrustedBaseCommit
	if !sourcegit.ValidSHA1(headCommit) || !sourcegit.ValidSHA1(baseCommit) {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	if !devopsv1.RepositoryMatchesSource(AdapterID, command.BindingRevision.Spec) {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	material, err := fetcher.credentials.Resolve(
		ctx,
		command.Connection.Metadata.Scope,
		command.Connection.Spec.FetchCredentialRef,
	)
	if err != nil {
		return sourceacquisition.ArchiveContent{}, sourcegit.Failure(ctx, err)
	}
	defer material.Clear()
	credential, err := sourcecredential.NewMaterial(
		sourcecredential.PurposeFetch, material.Current, nil,
	)
	if err != nil {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	defer credential.Clear()
	providerClient, closeClient, err := providerHTTPClient(
		ctx, fetcher.client, fetcher.trust, command.Connection.Metadata.Scope,
		command.Connection.Spec.EndpointOrigin,
	)
	if err != nil {
		return sourceacquisition.ArchiveContent{}, sourcegit.Failure(ctx, err)
	}
	defer closeClient()
	return sourcegit.Fetch(ctx, command, destination, providerClient, credential.Current, "refs/pull/"+strconv.FormatUint(command.Lease.Run.Input.Change.Number, 10)+"/head")
}
