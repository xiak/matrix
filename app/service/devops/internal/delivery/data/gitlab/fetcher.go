package gitlab

import (
	"context"
	"errors"
	"io"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcegit"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
)

type Fetcher struct {
	credentials CredentialResolver
	trust       TrustResolver
}

func NewFetcher(credentials CredentialResolver, trust TrustResolver) (*Fetcher, error) {
	if credentials == nil || trust == nil {
		return nil, errors.New("GitLab fetch resolvers are required")
	}
	return &Fetcher{credentials, trust}, nil
}

func (*Fetcher) ID() devops.ResourceID { return devops.GitLabAdapterID }

func (f *Fetcher) Fetch(ctx context.Context, cmd sourceacquisition.Command, out io.Writer) (sourceacquisition.ArchiveContent, error) {
	var none sourceacquisition.ArchiveContent
	change := cmd.Lease.Run.Input.Change
	spec := cmd.BindingRevision.Spec
	if f == nil || ctx == nil || out == nil || sourceacquisition.ValidateCommand(cmd) != nil || cmd.Lease.Mode != runlifecycle.ClaimExecute ||
		cmd.Connection.Status.Health != devops.SourceConnectionReady || !devops.RepositoryMatchesSource(f.ID(), spec) ||
		!sourcegit.ValidSHA1(change.HeadCommit) || !sourcegit.ValidSHA1(change.TrustedBaseCommit) {
		return none, sourceacquisition.ErrSourceUnavailable
	}
	s, _ := openService(ctx, cmd.Connection, f.credentials, f.trust, "")
	if s == nil {
		return none, sourceacquisition.ErrSourceUnavailable
	}
	defer s.close()
	live, branch, status := s.mergeRequest(ctx, spec, change.Number, 20)
	if status == domain.SourceChanged || status == domain.SourceReadable && live != change {
		return none, sourceacquisition.ErrCommitMismatch
	}
	if status != domain.SourceReadable {
		return none, sourceacquisition.ErrSourceUnavailable
	}
	// Forks are excluded above. Read both exact advertised refs from the
	// binding's origin, never a clone URL or repository from an MR payload.
	client := sourcegit.NewClient(s.roots)
	defer client.CloseIdleConnections()
	return sourcegit.Fetch(ctx, cmd, out, client, s.credential.Current, "refs/heads/"+branch)
}
